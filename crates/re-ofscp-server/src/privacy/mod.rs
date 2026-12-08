//! The shared visibility policy (spec §6.1) and the relationships it
//! depends on.
//!
//! Every surface that shows presence, profile extras or group memberships
//! asks [`Policy::admits`] whether a [`Viewer`] may see a subject's data.
//! Identity is always `(handle, domain)` (security requirement 1): a remote
//! `alice@b.com` never matches local `alice`, in the allow and deny lists
//! as in every tier. Settled in lost-conn/ofscp#26: anonymous viewers
//! satisfy only `public`, `allowList` overrides even `nobody`, `denyList`
//! even `public`, and the lists never match an anonymous viewer.
//!
//! The `sharedGroups` and `contacts` tiers depend on state other modules
//! own, reached through two seams, [`GroupMemberships`] and [`Contacts`].
//! The app answers group memberships from its groups (`groups::Groups`,
//! docs/decisions/0014) and contacts from its contact book
//! (`contacts::ContactBook`, docs/decisions/0028). A third seam,
//! [`Blocks`], makes a viewer the subject has blocked count as if in the
//! subject's deny list (decision 0028). [`NoGroupsHosted`], [`NoContacts`]
//! and [`NoBlocks`] stay the defaults of a bare [`Relationships`].

pub mod dm_prefs;
pub mod seams;

use re_ofscp_types::Actor;
use re_ofscp_types::profile::Visibility;

use crate::signing::Verified;

pub use dm_prefs::{DmAllow, DmOthers, DmPreferences};
pub use seams::{
    Blocks, Contacts, DefaultDmPreferences, DmPreferencesSource, GroupMemberships, Liveness,
    NoBlocks, NoConnections, NoContacts, NoGroupsHosted, RelError, Relationships,
};

/// Who is asking to see a subject's data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Viewer {
    /// An unsigned request: satisfies only `public`.
    Anonymous,
    /// A user, local or remote, by `(handle, domain)`.
    Actor(Actor),
}

impl Viewer {
    /// The viewer behind a verified request, or [`Viewer::Anonymous`] for
    /// one that carried no signing headers. A provider signature is never a
    /// viewer: the signature middleware answers it `403` or `401` (§4.5
    /// *Anonymous viewers*, §8 *Authorization*, lost-conn/ofscp#42).
    pub fn from_verified(verified: Option<&Verified>) -> Self {
        match verified {
            None => Self::Anonymous,
            Some(v) => Self::Actor(v.actor.clone()),
        }
    }

    /// The viewing user, if a user is viewing.
    pub fn actor(&self) -> Option<&Actor> {
        match self {
            Self::Actor(a) => Some(a),
            Self::Anonymous => None,
        }
    }
}

/// One of a subject's visibility settings, with the allow and deny lists
/// that override it (§6.1, §6.6).
#[derive(Debug, Clone, Copy)]
pub struct Policy<'a> {
    /// The tier.
    pub visibility: Visibility,
    /// Actors always admitted.
    pub allow: &'a [Actor],
    /// Actors always refused. Checked before the allow list.
    pub deny: &'a [Actor],
}

impl Policy<'_> {
    /// Whether `viewer` may see `subject`'s data under this policy.
    ///
    /// In order: the subject always sees their own data (even under
    /// `nobody`); then a viewer the subject has blocked is refused as if in
    /// the deny list (docs/decisions/0028), the deny list refuses and the
    /// allow list admits; then the tier decides. Lists match users only, so they never apply to
    /// anonymous viewers. A relationship lookup that fails is an
    /// error, never an admission (fail closed).
    pub async fn admits(
        &self,
        subject: &Actor,
        viewer: &Viewer,
        rel: &Relationships,
    ) -> Result<bool, RelError> {
        let user = viewer.actor();
        if user == Some(subject) {
            return Ok(true);
        }
        if let Some(user) = user {
            if self.deny.contains(user) || rel.blocks.blocked(subject, user).await? {
                return Ok(false);
            }
            if self.allow.contains(user) {
                return Ok(true);
            }
        }
        match (self.visibility, user) {
            (Visibility::Public, _) => Ok(true),
            (Visibility::Authenticated, Some(_)) => Ok(true),
            (Visibility::SharedGroups, Some(user)) => rel.groups.share_a_group(subject, user).await,
            (Visibility::Contacts, Some(user)) => rel.contacts.are_contacts(subject, user).await,
            (Visibility::Nobody, _)
            | (Visibility::Authenticated | Visibility::SharedGroups | Visibility::Contacts, None) => {
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests;
