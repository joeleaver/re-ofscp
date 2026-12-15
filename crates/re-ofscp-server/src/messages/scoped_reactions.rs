//! Adding and removing reactions in a [`ScopedLog`] (§7.1 *Reactions*),
//! once the caller has authorized the reaction (`scoped.rs`). The key and
//! body rules are `reactions.rs`'s.

use ofscp_core::Actor;
use ofscp_core::wire::ReactionPut;

use super::error::MessageError;
use super::fanout::{Live, Origin};
use super::model::{StoredMessage, StoredReaction};
use super::reactions::{Added, check_key, check_new_key, check_put};
use super::scoped::{NO_MESSAGE, ScopedLog};
use super::scoped_write::{Ungated, WriteGate};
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
        self.add_reaction_gated(actor, message_id, key, put, origin, &Ungated)
            .await
    }

    /// [`Self::add_reaction`], asking `gate` last: once the key and body
    /// have passed and no reaction of the actor's with `key` was found,
    /// just before it is written (spec §6.9, §7.4 *Write paths*).
    pub async fn add_reaction_gated(
        &self,
        actor: &Actor,
        message_id: &str,
        key: &str,
        put: Result<&ReactionPut, Invalid>,
        origin: Option<&Origin>,
        gate: &dyn WriteGate,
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
        // A repeated add answers the reaction the actor holds whatever
        // the gate would decide, as a DM delivery's duplicate lookup does
        // (§6.9; spec §7.4 *Write paths*, lost-conn/ofscp#76).
        if let Some(r) = m.store.reaction(&message.id, actor, key).await? {
            return Ok(self.existing_reaction(&message, r, origin));
        }
        gate.check().await?;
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
            guarded: self.guarded,
        };
        let reaction = match m.store.insert_reaction(&new).await {
            Ok(r) => r,
            // Added meanwhile by another process.
            Err(DbError::Conflict(e)) => {
                return match m.store.reaction(&message.id, actor, key).await? {
                    Some(_) if !self.still_live(&message).await? => {
                        Err(MessageError::NotFound(NO_MESSAGE))
                    }
                    Some(r) => Ok(self.existing_reaction(&message, r, origin)),
                    // Taken back meanwhile by an add that found the
                    // message deleted: so is this one.
                    None if !self.still_live(&message).await? => {
                        Err(MessageError::NotFound(NO_MESSAGE))
                    }
                    None => Err(DbError::Conflict(e).into()),
                };
            }
            Err(e) => return Err(e.into()),
        };
        // The lock orders this add with a delete in this process only.
        // One in another process tombstones the message with no lock of
        // ours, and rhypedb has no transaction to bind the counter, the
        // insert and the tombstone together (decision 0012). So the
        // message is read again now that the reaction is written:
        // - a tombstone that landed before the counter was taken failed
        //   its compare-and-set (`take_counter`), and the add is `404`;
        // - one that landed after that, and before this read, is seen by
        //   it: the reaction is taken back, nothing is fanned out, `404`;
        // - one that lands after this read was made while the reaction
        //   already stood, so the reaction preceded the delete and stays
        //   on the tombstone, as one added earlier does (decision 0017).
        // Any failure from here on also takes the reaction back, so an
        // error answer never leaves a reaction behind. Only an undo that
        // itself fails (or a process that dies before it) can.
        match self.still_live(&message).await {
            Ok(true) => {}
            Ok(false) => {
                self.take_back(&reaction).await;
                return Err(MessageError::NotFound(NO_MESSAGE));
            }
            Err(e) => {
                self.take_back(&reaction).await;
                return Err(e);
            }
        }
        let live = Live::reaction_added(&message, &reaction);
        m.fanout.deliver(self.scope, live, origin).await;
        Ok(Added::New(reaction))
    }

    /// Whether `message` is still in the log and not a tombstone, as read
    /// from the database now.
    async fn still_live(&self, message: &StoredMessage) -> Result<bool, MessageError> {
        let now = self
            .messages
            .store
            .message(self.scope.log_key(), message.id.as_str())
            .await?;
        Ok(now.is_some_and(|m| !m.is_deleted()))
    }

    /// Remove `reaction`, just written and never announced, because the
    /// add it belongs to is not answered with it. A failure is logged: the
    /// reaction then stays, unannounced (decision 0017).
    async fn take_back(&self, reaction: &StoredReaction) {
        if let Err(e) = self.drop_reaction(reaction).await {
            tracing::warn!(
                error = %e,
                reaction = reaction.id.as_str(),
                "taking back an unanswered reaction failed"
            );
        }
    }

    /// Delete reaction `r`. Its image may be an upload it holds: the
    /// sweeper is told to recheck that, ahead of the delete in case its
    /// later word is lost.
    async fn drop_reaction(&self, r: &StoredReaction) -> Result<(), MessageError> {
        let m = self.messages;
        let holder = Holder::Reaction {
            id: r.id.as_str(),
            scope: self.scope.log_key(),
        };
        let holds = r.image.is_some() && r.author.is_local_to(&m.home);
        if holds {
            m.uploads
                .release_holder(holder, &[], m.now().saturating_add(STALE_SECS))
                .await?;
        }
        m.store.delete_reaction(&r.id).await?;
        if holds && let Err(e) = m.uploads.release_holder(holder, &[], m.now()).await {
            tracing::warn!(error = %e, "releasing a reaction's image failed");
        }
        Ok(())
    }

    /// A repeated add (§7.1): nothing changes, and a WebSocket requester
    /// alone gets the existing reaction as `reaction.added`. The caller
    /// holds the log's lock.
    fn existing_reaction(
        &self,
        message: &StoredMessage,
        r: StoredReaction,
        origin: Option<&Origin>,
    ) -> Added {
        if let Some(origin) = origin {
            let live = Live::reaction_added(message, &r);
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
        if let Some(r) = &existing {
            self.drop_reaction(r).await?;
        }
        let removed = existing.is_some();
        let live = Live::reaction_removed(&message, key, actor);
        if !removed {
            if let Some(origin) = origin {
                m.fanout.answer(self.scope, live, origin);
            }
            return Ok(false);
        }
        m.fanout.deliver(self.scope, live, origin).await;
        Ok(true)
    }
}
