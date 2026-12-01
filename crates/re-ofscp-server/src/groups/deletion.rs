//! Deleting a group (§5.5; docs/decisions/0014, *Deletion without
//! transactions*).
//!
//! A deletion begins with one write, which hides the group, and everything
//! after it follows from that write. It is conditional on the owner and the
//! revision the caller was judged against, so a deletion that stalled, or
//! whose statement the database applies late, never takes a group that has
//! changed since, least of all one that is another's by then. It moves the
//! revision, so an edit or a transfer prepared against an earlier read of
//! the group cannot write either.

use re_ofscp_types::Actor;

use super::model::StoredGroup;
use super::ops::{GroupError, NO_GROUP, UPDATE_ATTEMPTS, announce_unless, lost_claim};
use super::placing::GROUP_KEPT_CHANGING;
use super::store::{GroupStore, status};
use super::{AccessChange, Groups};
use crate::db::{DbError, Ql};

const NOT_OWNER: &str = "only the owner may delete a group";

/// How often a deletion judges a group that other writes keep changing. Each
/// round follows another write's success. High, because no edit should be
/// able to hold a deletion off. It pauses in between as an edit does, for no
/// longer than an edit's longest pause: 1.7 s in all.
const DELETE_ATTEMPTS: usize = 20;

/// What became of beginning a deletion.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Begun {
    /// This call hid the group: what follows is the caller's to do.
    Deleting,
    /// The group is not the actor's any more. Nothing was written.
    NotOwner,
    /// The group is gone, or another deletion has begun.
    Gone,
    /// The group changed before every write. Nothing was written: each is
    /// known to have missed.
    KeptChanging,
}

impl GroupStore {
    /// Begin deleting `group` (as read): from now on it is invisible, and at
    /// its next revision. Only while it is active, has the owner it was read
    /// with, and is at the revision it was read at (compare-and-set,
    /// decision 0012). `false` if not: nothing was written. Sent once, never
    /// again: after an error it may or may not have been applied, or be yet.
    pub async fn mark_deleting(&self, group: &StoredGroup) -> Result<bool, DbError> {
        let q = Ql::new("Group.filter(.group_id == ")
            .str(&group.id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(" && .revision == ")
            .int(group.revision)
            .raw(" && .owner == ")
            .str(&group.owner.to_string())
            .raw(").update({ status: ")
            .str(status::DELETING)
            .raw(", revision: ")
            .int(group.revision.saturating_add(1))
            .raw(" })");
        Ok(!self.guarded_write(&q).await?.into_objects().is_empty())
    }
}

impl Groups {
    /// Begin deleting `group` (as read) for `owner`, judging it again
    /// whenever it changed before the write. On an error nobody knows whether
    /// the group is being deleted: the readers are told to look, and the
    /// sweeper finishes the deletion if it is.
    pub(super) async fn begin_deletion(
        &self,
        owner: &Actor,
        mut group: StoredGroup,
    ) -> Result<Begun, DbError> {
        for attempt in 1..=DELETE_ATTEMPTS {
            if group.owner != *owner {
                return Ok(Begun::NotOwner);
            }
            let marked = self.store.mark_deleting(&group).await;
            // A failed mark may have hidden the group: tell live readers
            // now, as every revoking write does. It may also have taken the
            // group from its owner's group list (§5.7, decision 0018).
            announce_unless(
                &marked,
                |_| true,
                || {
                    self.changed(AccessChange::Group {
                        group_id: group.id.clone(),
                    });
                    self.tell_listeners(&group.id, owner);
                },
            );
            if marked? {
                return Ok(Begun::Deleting);
            }
            let Some(now) = self.store.group(&group.id).await? else {
                return Ok(Begun::Gone);
            };
            group = now;
            if attempt < DELETE_ATTEMPTS {
                lost_claim(attempt.min(UPDATE_ATTEMPTS)).await;
            }
        }
        Ok(Begun::KeptChanging)
    }

    /// `DELETE /api/groups/{groupId}`: owner only. The group disappears
    /// at once; its channels and memberships are purged after, and the
    /// sweeper finishes the purge if this one is interrupted.
    pub async fn delete_group(&self, actor: &Actor, group_id: &str) -> Result<(), GroupError> {
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        match self.begin_deletion(actor, group).await? {
            Begun::Deleting => {}
            Begun::NotOwner => return Err(GroupError::Forbidden(NOT_OWNER)),
            Begun::Gone => return Err(GroupError::NotFound(NO_GROUP)),
            Begun::KeptChanging => return Err(GroupError::Conflict(GROUP_KEPT_CHANGING)),
        }
        self.finish_own_deletion(actor, group_id).await;
        Ok(())
    }

    /// What follows once this call has hidden group `group_id` of `owner`'s:
    /// everyone is told, and the rows purged. The group is deleted whatever
    /// becomes of this, so nothing that fails here is the caller's failure:
    /// it is logged, and the sweeper finishes it.
    pub(super) async fn finish_own_deletion(&self, owner: &Actor, group_id: &str) {
        // Live readers (WebSocket subscriptions) find a group's channels
        // through its channel rows, which the purge removes: name every
        // channel now, while the rows are still there. They are read after
        // `mark_deleting`, so none that was readable is missed (none
        // becomes readable afterwards). If they cannot be read, the purge
        // is left to the sweeper, so whoever receives the `Group` change
        // can still find them.
        let channels = self.store.channel_ids(group_id).await;
        if let Ok(ids) = &channels {
            for channel_id in ids {
                self.channel_changed(group_id, channel_id);
            }
        }
        self.changed(AccessChange::Group {
            group_id: group_id.to_owned(),
        });
        // The owner still is `owner`: the mark wanted that, and no transfer
        // commits on a group that is not active.
        self.tell_listeners(group_id, owner);
        // Group lists (§5.7 *My groups*, decision 0018) find members
        // through the membership rows, which the purge also removes: each
        // is ended, and its member named to the listeners, first
        // (`ending.rs`). Live subscriptions need no per-member change: the
        // channel changes above already re-check every one.
        let ended = self.end_memberships(group_id).await;
        match (channels, ended) {
            (Ok(_), Ok(true)) => {
                if let Err(e) = self.store.purge_group(group_id).await {
                    tracing::warn!(error = %e, group_id, "purging a deleted group failed; the sweeper will finish it");
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                tracing::warn!(error = %e, group_id, "listing a deleted group's channels or ending its memberships failed; the sweeper will purge it");
            }
            (Ok(_), Ok(false)) => {
                tracing::warn!(
                    group_id,
                    "a deleted group's memberships kept changing; the sweeper will end them and purge it"
                );
            }
        }
    }
}
