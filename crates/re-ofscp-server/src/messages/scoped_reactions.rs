//! Adding and removing reactions in a [`ScopedLog`] (§7.1 *Reactions*),
//! once the caller has authorized the reaction (`scoped.rs`). The key and
//! body rules are `reactions.rs`'s.

use ofscp_core::Actor;
use ofscp_core::wire::ReactionPut;

use super::error::MessageError;
use super::fanout::{Live, Origin};
use super::model::StoredReaction;
use super::reactions::{Added, check_key, check_new_key, check_put};
use super::scoped::{NO_MESSAGE, ScopedLog};
use super::store::Counter;
use super::store_reactions::NewReaction;
use super::validate::Invalid;
use crate::db::DbError;
use crate::db::doc::new_id;
use crate::media::refs::{Claim, Holder, STALE_SECS};

impl ScopedLog<'_> {
    /// Add `actor`'s reaction `key` to message `message_id`, in §7.1's
    /// order of the checks that follow the caller's. `put` is the body as
    /// read, or why it is malformed: that is answered only at the last
    /// step, so it tells a caller refused by an earlier one nothing.
    pub async fn add_reaction(
        &self,
        actor: &Actor,
        message_id: &str,
        key: &str,
        put: Result<&ReactionPut, Invalid>,
        origin: Option<&Origin>,
    ) -> Result<Added, MessageError> {
        let m = self.messages;
        // Every check runs under the log's lock. A delete tombstones the
        // message under it, so an add that read the message before a
        // delete landed cannot store a reaction, or answer one, after the
        // `message.deleted` that delete fans out. The existing reaction is
        // looked for under it too, so that its answer is ordered as a
        // change found then (§7.1, Q104).
        let _turn = m.locks.lock(self.scope.log_key()).await;
        let message = self.message(message_id).await?;
        // A tombstone takes no new reactions (decision 0017).
        if message.is_deleted() {
            return Err(MessageError::NotFound(NO_MESSAGE));
        }
        check_new_key(key)?;
        let put = put?;
        check_put(put)?;
        if let Some(r) = m.store.reaction(&message.id, actor, key).await? {
            return Ok(self.existing_reaction(r, origin));
        }
        // An image that is one of the author's uploads here is claimed for
        // the reaction before it is written (§5.8 *Revocation*). One
        // removed meanwhile is no longer an upload: the image stays a
        // plain URL, as any other (§7.1).
        let id = new_id("rct_")?;
        let claim = match put.image.as_deref() {
            Some(url) => match m.uploads.reaction_image(actor, url).await? {
                Some(upload) => {
                    let holder = Holder::Reaction {
                        id: &id,
                        scope: self.scope.log_key(),
                    };
                    m.uploads
                        .claim(std::slice::from_ref(&upload), holder)
                        .await?
                        .unwrap_or_else(Claim::none)
                }
                None => Claim::none(),
            },
            None => Claim::none(),
        };
        let n = m
            .store
            .take_counter(&message.id, Counter::Reactions)
            .await?
            .ok_or(MessageError::NotFound(NO_MESSAGE))?;
        let now = m.now();
        if !claim.fresh(now) {
            return Err(MessageError::Db(DbError::Contended(
                "the reaction took too long after claiming its image".to_owned(),
            )));
        }
        let new = NewReaction {
            id: &id,
            message_id: &message.id,
            channel_id: self.scope.log_key(),
            group_id: self.scope.group_key(),
            n,
            author: actor,
            key,
            unicode: put.unicode.as_deref(),
            image: put.image.as_deref(),
            now,
        };
        let reaction = match m.store.insert_reaction(&new).await {
            Ok(r) => r,
            // Added meanwhile by another process.
            Err(DbError::Conflict(e)) => {
                return match m.store.reaction(&message.id, actor, key).await? {
                    Some(r) => Ok(self.existing_reaction(r, origin)),
                    None => Err(DbError::Conflict(e).into()),
                };
            }
            Err(e) => return Err(e.into()),
        };
        if let Some(live) = Live::reaction_added(self.scope, &reaction) {
            m.fanout.deliver(self.scope, live, origin).await;
        }
        Ok(Added::New(reaction))
    }

    /// A repeated add (§7.1): nothing changes, and a WebSocket requester
    /// alone gets the existing reaction as `reaction.added`. The caller
    /// holds the log's lock.
    fn existing_reaction(&self, r: StoredReaction, origin: Option<&Origin>) -> Added {
        if let Some(origin) = origin
            && let Some(live) = Live::reaction_added(self.scope, &r)
        {
            self.messages.fanout.answer(self.scope, live, origin);
        }
        Added::Existing(r)
    }

    /// Remove `actor`'s reaction `key` from message `message_id`. Removing
    /// a reaction the actor does not hold changes nothing and fans out
    /// nothing; on a WebSocket the requester alone gets its answer, sent
    /// under the log's lock so it is ordered with the reaction's events
    /// (§7.1, Q104). Whether one was removed.
    pub async fn remove_reaction(
        &self,
        actor: &Actor,
        message_id: &str,
        key: &str,
        origin: Option<&Origin>,
    ) -> Result<bool, MessageError> {
        let m = self.messages;
        let message = self.message(message_id).await?;
        check_key(key)?;
        let _turn = m.locks.lock(self.scope.log_key()).await;
        let existing = m.store.reaction(&message.id, actor, key).await?;
        // An image may be an upload it holds: the sweeper is told to
        // recheck, ahead of the delete in case its later word is lost.
        let holds = existing
            .as_ref()
            .is_some_and(|r| r.image.is_some() && actor.is_local_to(&m.home));
        if let (Some(r), true) = (&existing, holds) {
            let holder = Holder::Reaction {
                id: r.id.as_str(),
                scope: self.scope.log_key(),
            };
            m.uploads
                .release_holder(holder, &[], m.now().saturating_add(STALE_SECS))
                .await?;
        }
        if let Some(r) = &existing {
            m.store.delete_reaction(&r.id).await?;
        }
        if let (Some(r), true) = (&existing, holds) {
            let holder = Holder::Reaction {
                id: r.id.as_str(),
                scope: self.scope.log_key(),
            };
            if let Err(e) = m.uploads.release_holder(holder, &[], m.now()).await {
                tracing::warn!(error = %e, "releasing a reaction's image failed");
            }
        }
        let removed = existing.is_some();
        let live = Live::reaction_removed(self.scope, &message.id, key, actor);
        if !removed {
            if let (Some(origin), Some(live)) = (origin, live) {
                m.fanout.answer(self.scope, live, origin);
            }
            return Ok(false);
        }
        if let Some(live) = live {
            m.fanout.deliver(self.scope, live, origin).await;
        }
        Ok(true)
    }
}
