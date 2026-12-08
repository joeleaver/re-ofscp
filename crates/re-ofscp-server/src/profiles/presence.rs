//! Presence (spec §6.4, §7.5): what a viewer sees of a subject's presence,
//! setting your own, and telling the real-time layer when what a subject
//! shows may have changed (docs/decisions/0009, 0037).
//!
//! The REST endpoints and the WebSocket fan-out both go through
//! [`Profiles::presence_view`] and [`Profiles::shown_to`], so the two
//! surfaces return the same value to the same viewer, as §7.5 requires.
//! `PUT /api/me/presence` and `presence.set` both go through
//! [`Profiles::set_presence`].

use re_ofscp_types::Actor;
use re_ofscp_types::profile::{Availability, Presence, PresenceUpdate};

use super::validate::{self, Invalid};
use super::{ProfileError, Profiles, StoredPresence, StoredPrivacy, hidden_presence, policy};
use crate::db::DbError;
use crate::privacy::Viewer;

/// Told when what a local subject shows of their presence may have
/// changed: their stored presence, their connections, or their privacy
/// settings. The provider's WebSocket hub implements it to fan out
/// `presence.update` (§7.5); a call that changed nothing for a viewer
/// sends that viewer nothing.
pub trait PresenceWatch: Send + Sync {
    /// `subject`'s presence, or who may see it, may have changed.
    fn presence_changed(&self, subject: &Actor);
}

/// [`PresenceWatch`] for states with no real-time layer to tell.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPresenceWatch;

impl PresenceWatch for NoPresenceWatch {
    fn presence_changed(&self, _: &Actor) {}
}

/// A subject's presence and presence policy, read once to be shown to
/// any number of viewers ([`Profiles::shown_to`]).
#[derive(Debug, Clone)]
pub struct PresenceView {
    subject: Actor,
    privacy: StoredPrivacy,
    presence: Presence,
}

impl PresenceView {
    /// Whose presence it is.
    pub fn subject(&self) -> &Actor {
        &self.subject
    }
}

/// Why setting a presence failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetPresenceError {
    /// The update is not acceptable (`400`, or `bad_request` over the
    /// WebSocket).
    #[error(transparent)]
    Invalid(Invalid),
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

impl Profiles {
    /// The presence a permitted viewer sees: `offline` unless the subject
    /// has a live connection, in which case their explicit availability
    /// (`online` if never set); `status`, `lastSeen` and metadata as stored.
    pub fn effective_presence(&self, subject: &Actor, stored: Option<StoredPresence>) -> Presence {
        let connected = self.liveness.is_connected(subject);
        match stored {
            None => Presence {
                availability: if connected {
                    Availability::Online
                } else {
                    Availability::Offline
                },
                ..hidden_presence()
            },
            Some(p) => Presence {
                availability: if connected {
                    p.availability.into()
                } else {
                    Availability::Offline
                },
                status: p.status,
                last_seen: p.last_seen,
                metadata: p.metadata,
            },
        }
    }

    /// Local user `handle`'s presence and presence policy, as they are now;
    /// `None` unless `handle` is an active account (unknown, disabled or
    /// pending users have no presence to show: REST answers them `404`,
    /// and the WebSocket ends their subscriptions).
    pub async fn presence_view(&self, handle: &str) -> Result<Option<PresenceView>, ProfileError> {
        if self.store.profile(handle).await?.is_none() {
            return Ok(None);
        }
        let subject = self.local_actor(handle)?;
        let privacy = self.store.privacy(handle).await?;
        let stored = self.store.presence(handle).await?;
        let presence = self.effective_presence(&subject, stored);
        Ok(Some(PresenceView {
            subject,
            privacy,
            presence,
        }))
    }

    /// What `viewer` sees of `view` (§6.1, §6.4, §7.5): the subject's
    /// presence if `presenceVisibility` (with its allow and deny lists)
    /// admits them, else [`hidden_presence`].
    pub async fn shown_to(
        &self,
        view: &PresenceView,
        viewer: &Viewer,
    ) -> Result<Presence, ProfileError> {
        let admitted = policy(&view.privacy, view.privacy.presence)
            .admits(&view.subject, viewer, &self.relationships)
            .await?;
        Ok(if admitted {
            view.presence.clone()
        } else {
            hidden_presence()
        })
    }

    /// What `viewer` sees of local user `handle`'s presence (§6.4, §7.5);
    /// `None` unless `handle` is an active account.
    pub async fn presence_for(
        &self,
        handle: &str,
        viewer: &Viewer,
    ) -> Result<Option<Presence>, ProfileError> {
        let Some(view) = self.presence_view(handle).await? else {
            return Ok(None);
        };
        self.shown_to(&view, viewer).await.map(Some)
    }

    /// Replace local `actor`'s explicit presence with `update` (§6.4
    /// `PUT /api/me/presence`, §7.5 `presence.set`: a full replace, so an
    /// absent `status` clears it), tell the watcher, and return the
    /// actor's own presence. `offline` never gets here: it is not a
    /// `SetAvailability`, so decoding the update refuses it.
    pub async fn set_presence(
        &self,
        actor: &Actor,
        update: &PresenceUpdate,
        now: i64,
    ) -> Result<Presence, SetPresenceError> {
        validate::presence_update(update).map_err(SetPresenceError::Invalid)?;
        let stored = self
            .store
            .set_presence(
                actor.handle(),
                update.availability,
                update.status.as_deref(),
                update.new_metadata(),
                now,
            )
            .await?;
        self.watch.presence_changed(actor);
        Ok(self.effective_presence(actor, Some(stored)))
    }

    /// Local `actor`'s last live connection ended at `now` (§7.5): record
    /// `lastSeen` and tell the watcher. The watcher is told even if the
    /// write fails, since the subject's availability changed regardless.
    pub async fn last_connection_ended(&self, actor: &Actor, now: i64) -> Result<(), DbError> {
        let recorded = self.store.record_last_seen(actor.handle(), now).await;
        self.watch.presence_changed(actor);
        recorded
    }

    /// Local `actor`'s privacy settings changed: who may see their
    /// presence may have changed too, so tell the watcher.
    pub fn privacy_changed(&self, actor: &Actor) {
        self.watch.presence_changed(actor);
    }
}
