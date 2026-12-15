//! User profiles, presence, membership listing and privacy settings
//! (spec §5.1, §6; docs/decisions/0009).
//!
//! [`Profiles`] decides what a [`Viewer`] sees of a subject; the routes in
//! [`routes`] only translate HTTP. Presence ([`presence`]) is shared with
//! the WebSocket fan-out (§7.5), so the REST and real-time surfaces filter
//! identically, as §7.5 requires.

pub mod avatar;
pub mod memberships;
pub mod presence;
pub mod privacy_lists;
pub mod routes;
pub mod store;
pub mod user_ref;
pub mod validate;

use std::sync::Arc;

use re_ofscp_types::profile::{
    Availability, GroupEntry, Presence, PrivacySettings, UserGroups, UserProfile,
};
use re_ofscp_types::{Actor, Authority};

use crate::db::{Db, DbError};
use crate::privacy::{Liveness, Policy, RelError, Relationships, Viewer};
use crate::timefmt::timestamp;

pub use presence::{NoPresenceWatch, PresenceView, PresenceWatch, SetPresenceError};
pub use store::{ProfileStore, StoredPresence, StoredPrivacy, StoredProfile};

/// Why a profile operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// A relationship lookup failed.
    #[error(transparent)]
    Rel(#[from] RelError),
}

/// Profiles, presence and privacy for this provider's users.
pub struct Profiles {
    /// This provider's authority.
    pub domain: Authority,
    /// Storage.
    pub store: ProfileStore,
    /// Groups and contacts, for the visibility tiers.
    pub relationships: Relationships,
    /// Live connections, for online/offline.
    pub liveness: Arc<dyn Liveness>,
    /// Told when what a subject shows of their presence may have changed.
    watch: Arc<dyn PresenceWatch>,
}

/// The uniform presence a viewer who may not see the subject's gets: the
/// same as genuinely offline, without `status` or `lastSeen` (§7.5).
pub fn hidden_presence() -> Presence {
    Presence {
        availability: Availability::Offline,
        status: None,
        last_seen: None,
        metadata: Vec::new(),
    }
}

impl Profiles {
    /// Profiles over `db`, with the given relationships and liveness,
    /// telling `watch` when a subject's presence may have changed.
    pub fn new(
        domain: Authority,
        db: Arc<Db>,
        relationships: Relationships,
        liveness: Arc<dyn Liveness>,
        watch: Arc<dyn PresenceWatch>,
    ) -> Self {
        Self {
            domain,
            store: ProfileStore::new(db),
            relationships,
            liveness,
            watch,
        }
    }

    /// The active local user `user_ref` (§2.2) names, or `None` for every
    /// subject §6.1 answers `404`: malformed, another provider's user,
    /// unknown, disabled or pending. The REST viewer endpoints and
    /// `presence.subscribe` (§7.5) both resolve their subjects here.
    pub async fn hosted_subject(&self, user_ref: &str) -> Result<Option<StoredProfile>, DbError> {
        match user_ref::local_handle(user_ref, &self.domain) {
            Some(handle) => self.store.profile(&handle).await,
            None => Ok(None),
        }
    }

    /// The local actor `handle`.
    pub fn local_actor(&self, handle: &str) -> Result<Actor, DbError> {
        Actor::new(handle, self.domain.clone())
            .map_err(|e| DbError::Decode(format!("stored handle {handle:?}: {e}")))
    }

    /// `profile` as a `UserProfile` (§5.1.1), with the bio when `with_bio`.
    pub fn render(&self, profile: StoredProfile, with_bio: bool) -> UserProfile {
        UserProfile {
            id: user_ref::user_uri(&profile.handle, &self.domain),
            domain: self.domain.clone(),
            display_name: Some(profile.display_name),
            avatar: profile.avatar,
            bio: profile.bio.filter(|_| with_bio),
            guest: profile.guest.as_ref().map(|_| true),
            expires_at: profile
                .guest
                .as_ref()
                .and_then(|g| g.expires_at)
                .map(timestamp),
            updated_at: timestamp(profile.updated_at),
            metadata: profile.metadata,
            handle: profile.handle,
        }
    }

    /// The `UserProfile` of the active account `handle`, without its bio
    /// (what anyone may see); `None` if there is no such account.
    pub async fn profile_of(&self, handle: &str) -> Result<Option<UserProfile>, DbError> {
        Ok(self
            .store
            .profile(handle)
            .await?
            .map(|p| self.render(p, false)))
    }

    /// What `viewer` sees of `profile` (§6.2): the `UserProfile` always,
    /// and the bio only if the subject's `profileVisibility` admits them.
    pub async fn profile_for(
        &self,
        profile: StoredProfile,
        viewer: &Viewer,
    ) -> Result<UserProfile, ProfileError> {
        let subject = self.local_actor(&profile.handle)?;
        let privacy = self.store.privacy(&profile.handle).await?;
        let with_bio = profile.bio.is_some()
            && policy(&privacy, privacy.profile)
                .admits(&subject, viewer, &self.relationships)
                .await?;
        Ok(self.render(profile, with_bio))
    }

    /// The groups `viewer` sees local user `handle` in (§6.5): none unless
    /// `membershipVisibility` admits them, and then only groups the viewer
    /// may know of.
    pub async fn groups_for(
        &self,
        handle: &str,
        viewer: &Viewer,
    ) -> Result<UserGroups, ProfileError> {
        let subject = self.local_actor(handle)?;
        let privacy = self.store.privacy(handle).await?;
        let groups = if policy(&privacy, privacy.membership)
            .admits(&subject, viewer, &self.relationships)
            .await?
        {
            self.relationships
                .groups
                .groups_visible_to(&subject, viewer)
                .await?
        } else {
            Vec::new()
        };
        Ok(UserGroups {
            groups: groups.into_iter().map(|id| GroupEntry { id }).collect(),
            metadata: Vec::new(),
        })
    }
}

/// One visibility setting of `privacy`, with its lists.
fn policy(privacy: &StoredPrivacy, visibility: re_ofscp_types::profile::Visibility) -> Policy<'_> {
    Policy {
        visibility,
        allow: &privacy.allow,
        deny: &privacy.deny,
    }
}

/// `privacy` on the wire (§6.6).
pub fn render_privacy(privacy: StoredPrivacy) -> PrivacySettings {
    PrivacySettings {
        presence_visibility: privacy.presence.into(),
        profile_visibility: privacy.profile.into(),
        membership_visibility: privacy.membership.into(),
        allow_list: privacy.allow,
        deny_list: privacy.deny,
        metadata: privacy.metadata,
    }
}
