//! Creating, editing and deleting messages in a [`ScopedLog`] (§7.1), once
//! the caller has authorized the write (`scoped.rs`).

use futures_util::future::BoxFuture;
use ofscp_core::Actor;
use ofscp_core::wire::MessageUpdate;
use serde_json::Value;

use super::error::MessageError;
use super::fanout::{Live, Origin};
use super::model::StoredMessage;
use super::numbering::InlineBudget;
use super::pager::Mark;
use super::scoped::{Draft, NO_MESSAGE, Parent, ScopedLog, foreign_parent_key};
use super::store::{Counter, NewMessage, event_kind};
use super::uploads::hosted_ids;
use super::validate::{self, Invalid};
use super::{edit_window, log, tally};
use crate::db::DbError;
use crate::db::doc::new_id;
use crate::media::refs::{Claim, Holder, STALE_SECS};

const NOT_AUTHOR: &str = "only the author may edit a message";
const EDIT_CLOSED: &str = "the edit window of this message has closed";
const EDITED_MEANWHILE: &str = "the message was edited meanwhile; fetch it and retry";
const UNREADABLE: &str = "what is stored of the message cannot be read, so it cannot be edited";
const MAY_NOT_DELETE: &str = "only the author or a moderator may delete a message";
const UPLOAD_GONE: &str = "an attachment is no longer an upload on this provider: it was removed";

/// The `400` of a write whose attachment was removed by the sweeper after
/// the checks found it (§5.8 *Revocation*: "rejected as for an unknown
/// upload").
fn upload_gone() -> MessageError {
    MessageError::Invalid(Invalid(UPLOAD_GONE.to_owned()))
}

/// The `503` of a write that took too long after claiming its uploads to
/// rely on the claim (`media::refs::CLAIM_WRITE_SECS`): the client retries.
fn claim_stale() -> MessageError {
    MessageError::Db(DbError::Contended(
        "the write took too long after claiming its attachments".to_owned(),
    ))
}

/// How a delete was answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Deleted {
    /// The message is now a tombstone, and `message.deleted` fanned out.
    Now,
    /// It already was one; nothing changed and nothing fanned out.
    Already(Box<StoredMessage>),
}

/// What a caller does once a create's message is written, before the
/// message is announced, with the log's lock held: a DM delivery records
/// the conversation entries and sends `dm.conversation` there, which §6.9
/// orders before the `dm.message` (docs/decisions/0036). It cannot refuse
/// the message, which is written; it handles its own failures.
pub trait AfterWrite: Send + Sync {
    /// `message` was just written.
    fn written<'a>(&'a self, message: &'a StoredMessage) -> BoxFuture<'a, ()>;
}

/// The last check before a change to an existing message or its
/// reactions is made, after every check of the request itself (the
/// message, the author, the edit window, the body or key), under the log's
/// lock: a direct conversation's consent, which spec §6.9 orders last
/// (§7.4 *Write paths*, lost-conn/ofscp#76). A repeated reaction add is
/// answered before it is asked. It refuses with [`MessageError::Refused`].
pub trait WriteGate: Send + Sync {
    /// Whether the change may be made now.
    fn check(&self) -> BoxFuture<'_, Result<(), MessageError>>;
}

/// The [`WriteGate`] of a log that gates nothing (a channel's, whose
/// checks are the caller's and precede the write).
pub struct Ungated;

impl WriteGate for Ungated {
    fn check(&self) -> BoxFuture<'_, Result<(), MessageError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The [`AfterWrite`] of a create that needs none.
struct Nothing;

impl AfterWrite for Nothing {
    fn written<'a>(&'a self, _: &'a StoredMessage) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// How a create was answered (§7.1).
#[derive(Debug, Clone, PartialEq)]
pub enum Created {
    /// A new message (`201`).
    New(StoredMessage),
    /// The message an earlier create with the same `clientMessageId`
    /// made, as it now stands (`200`).
    Existing(StoredMessage),
}

/// A create that found another create pending on the log just after
/// settling it under the log's lock: only another process can have left
/// it there. A transient conflict, so `503` with `Retry-After` (as every
/// [`DbError::Contended`], `routes.rs`), never a guess at the ordinals.
pub(super) fn foreign_pending(log_key: &str) -> MessageError {
    MessageError::Db(DbError::Contended(format!(
        "log {log_key}: another process's create is pending"
    )))
}

pub(super) fn bad(e: serde_json::Error) -> MessageError {
    MessageError::Invalid(Invalid(format!("the body does not match the schema: {e}")))
}

impl ScopedLog<'_> {
    /// The `400` of a reply whose parent is not (or no longer) here.
    fn not_here(&self) -> Invalid {
        Invalid(match self.scope.as_channel() {
            Some(_) => "reference.id is not a message in this channel".to_owned(),
            None => "reference.id is not a message in this conversation".to_owned(),
        })
    }

    /// Fan `live` out (`fanout.rs`).
    async fn announce(&self, live: Live, origin: Option<&Origin>) {
        self.messages.fanout.deliver(self.scope, live, origin).await;
    }

    /// Write a checked new message and fan it out, under the log's lock.
    ///
    /// The create takes its timeline position and creation ordinal on the
    /// log, where it stays pending (`log::take_create`), then its author's
    /// ordinal and, for a reply, its position under the parent, then writes
    /// the message. Whatever happens after the log
    /// step, the create is settled: cleared once its message is written,
    /// its ordinals given back if not, so the counts stay exact (§7.7). A
    /// settle that itself fails leaves the create pending on the log, and
    /// the next create, marker or count in the log settles it
    /// (`ordinals.rs`).
    ///
    /// A create with a `clientMessageId` this author already used here is
    /// answered with that message ([`Created::Existing`]); a caller that
    /// must answer a duplicate before checking the body asks
    /// [`ScopedLog::duplicate`] first.
    pub async fn create(
        &self,
        draft: &Draft<'_>,
        origin: Option<&Origin>,
    ) -> Result<Created, MessageError> {
        self.create_then(draft, origin, &Nothing).await
    }

    /// [`Self::create`], running `after` once a new message is written,
    /// before it is announced, still under the log's lock.
    pub async fn create_then(
        &self,
        draft: &Draft<'_>,
        origin: Option<&Origin>,
        after: &dyn AfterWrite,
    ) -> Result<Created, MessageError> {
        let key = self.scope.log_key();
        let m = self.messages;
        let _turn = m.locks.lock(key).await;
        self.ensure_log().await?;
        // A create meets one log: the whole budget is its own.
        m.settle_counts(key, &InlineBudget::new()).await?;
        let pending = log::Pending {
            message_id: new_id("msg_")?,
            author: draft.actor.to_string(),
            // Only a parent held here hands out a reply position.
            parent: draft.parent.as_ref().and_then(|p| match p {
                Parent::InLog(p) => Some(p.id.as_str().to_owned()),
                Parent::Foreign { .. } => None,
            }),
        };
        // The message's uploads are claimed under its id before it can be
        // written, so the sweeper cannot remove them under it (§5.8
        // *Revocation*; docs/decisions/0029).
        let hosted = hosted_ids(&draft.doc.attachments, draft.actor.is_local_to(&m.home));
        let holder = Holder::Message {
            id: &pending.message_id,
            scope: key,
        };
        let claim = m
            .uploads
            .claim(&hosted, holder)
            .await?
            .ok_or_else(upload_gone)?;
        let db = m.store.db();
        let (mark, n) = match log::take_create(db, key, &pending, self.guarded).await? {
            log::CreateTake::Taken { seq, n, generation } => (Mark { seq, generation }, n),
            log::CreateTake::Closed => return Err(self.gone()),
            log::CreateTake::Unsettled => return Err(foreign_pending(key)),
        };
        let written = self.write_taken(draft, &pending, mark.seq, n, claim).await;
        match &written {
            Ok(Created::New(message)) => {
                if let Err(e) = log::clear_pending(db, key, &pending.message_id).await {
                    tracing::warn!(error = %e, log = key, "settling a create failed");
                }
                after.written(message).await;
                self.announce(Live::created(message, Some(mark)), origin)
                    .await;
            }
            // Not written, or taken back: give the ordinals back.
            Ok(Created::Existing(_)) | Err(_) => {
                if let Err(e) = m.settle_pending(key, &pending).await {
                    tracing::warn!(error = %e, log = key, "settling a create failed");
                }
            }
        }
        written
    }

    /// The rest of [`Self::create`], once the create holds position `seq`
    /// and creation ordinal `n` and is `pending` on the log, and its
    /// uploads are claimed by `claim`.
    async fn write_taken(
        &self,
        draft: &Draft<'_>,
        pending: &log::Pending,
        seq: i64,
        n: i64,
        claim: Claim,
    ) -> Result<Created, MessageError> {
        let (actor, key, store) = (draft.actor, self.scope.log_key(), &self.messages.store);
        let author_n = tally::take(store.db(), key, &pending.author, self.guarded).await?;
        let reply = match &draft.parent {
            Some(Parent::InLog(p)) => Some((
                &p.id,
                store
                    .take_counter(&p.id, Counter::Replies)
                    .await?
                    .ok_or_else(|| self.not_here())?,
            )),
            Some(Parent::Foreign { .. }) | None => None,
        };
        let foreign_parent = match &draft.parent {
            Some(Parent::Foreign { provider, id }) => {
                Some(foreign_parent_key(key, provider, id.as_str()))
            }
            _ => None,
        };
        let now = self.messages.now();
        let new = NewMessage {
            id: &pending.message_id,
            channel_id: key,
            group_id: self.scope.group_key(),
            seq,
            n,
            author_n,
            client_message_id: draft.client_message_id,
            author: actor,
            kind: draft.kind,
            reply,
            foreign_parent: foreign_parent.as_deref(),
            doc: draft.doc,
            now,
            edit_until: edit_window(draft.kind).map(|w| now.saturating_add(w.as_secs() as i64)),
            guarded: self.guarded,
        };
        if !claim.fresh(now) {
            return Err(claim_stale());
        }
        let message = match store.insert(&new).await {
            Ok(m) => m,
            // A concurrent create with the same key won (from another
            // process: this one holds the log's lock), or an earlier one
            // made it.
            Err(DbError::Conflict(e)) => match draft.client_message_id {
                Some(cmid) => {
                    return match store.by_client_key(key, actor, cmid).await? {
                        Some(m) => Ok(Created::Existing(m)),
                        None => Err(DbError::Conflict(e).into()),
                    };
                }
                None => return Err(DbError::Conflict(e).into()),
            },
            Err(e) => return Err(e.into()),
        };
        if !self.still_open().await? {
            store.remove(&message.id).await?;
            self.dropped(message.id.as_str(), &[], now).await;
            return Err(self.gone());
        }
        Ok(Created::New(message))
    }

    /// Edit message `message_id` as its author `actor`, with `body`, the
    /// `MessageUpdate` as received (a JSON object). The edit is built from
    /// the message as read under the log's lock, and written by a
    /// compare-and-set on its revision, so no concurrent edit is lost: in
    /// this process edits take turns, and one from another process that
    /// landed first makes this one a `409`.
    pub async fn edit(
        &self,
        actor: &Actor,
        message_id: &str,
        body: Value,
        origin: Option<&Origin>,
    ) -> Result<StoredMessage, MessageError> {
        self.edit_gated(actor, message_id, body, origin, &Ungated)
            .await
    }

    /// [`Self::edit`], asking `gate` once every check of the request has
    /// passed, before anything is claimed or written.
    pub async fn edit_gated(
        &self,
        actor: &Actor,
        message_id: &str,
        body: Value,
        origin: Option<&Origin>,
        gate: &dyn WriteGate,
    ) -> Result<StoredMessage, MessageError> {
        let m = self.messages;
        let _turn = m.locks.lock(self.scope.log_key()).await;
        let message = self.message(message_id).await?;
        // A tombstone has nothing left to edit (decision 0017).
        if message.is_deleted() {
            return Err(MessageError::NotFound(NO_MESSAGE));
        }
        if message.author != *actor {
            return Err(MessageError::Forbidden(NOT_AUTHOR));
        }
        if message.edit_until.is_some_and(|until| m.now() >= until) {
            return Err(MessageError::Forbidden(EDIT_CLOSED));
        }
        // Built from the stored body, an edit would lose it (decision 0025).
        if message.doc.unreadable {
            return Err(MessageError::Conflict(UNREADABLE));
        }
        let edit: MessageUpdate = serde_json::from_value(body).map_err(bad)?;
        validate::edit_shape(&message.kind, &edit)?;
        let attachments = match &edit.attachments {
            Some(list) => Some(
                validate::attachments(m.uploads.as_ref(), actor, actor.is_local_to(&m.home), list)
                    .await?,
            ),
            None => None,
        };
        let doc = validate::edited_doc(&message.kind, &message.doc, &edit, attachments)?;
        gate.check().await?;

        // New attachments are claimed before the edit is written; one that
        // replaced the old ones may drop some, so the sweeper is told to
        // recheck them, ahead of the write in case its later word is lost.
        let local = actor.is_local_to(&m.home);
        let holder = Holder::Message {
            id: message.id.as_str(),
            scope: self.scope.log_key(),
        };
        let kept = hosted_ids(&doc.attachments, local);
        let claim = match edit.attachments {
            Some(_) => m
                .uploads
                .claim(&kept, holder)
                .await?
                .ok_or_else(upload_gone)?,
            None => Claim::none(),
        };
        let replaces = edit.attachments.is_some() && local && !message.doc.attachments.is_empty();
        if replaces {
            m.uploads
                .release_holder(holder, &kept, m.now().saturating_add(STALE_SECS))
                .await?;
        }
        let mark = self.take_position().await?;
        let now = m.now();
        if !claim.fresh(now) {
            return Err(claim_stale());
        }
        let Some(edited) = m
            .store
            .update_doc(&message.id, message.revision, &doc, now)
            .await?
        else {
            // Deleted, or edited by another process, since it was read.
            return Err(match self.message(message_id).await? {
                gone if gone.is_deleted() => MessageError::NotFound(NO_MESSAGE),
                _ => MessageError::Conflict(EDITED_MEANWHILE),
            });
        };
        if replaces {
            self.dropped(edited.id.as_str(), &kept, now).await;
        }
        self.record(mark.seq, event_kind::UPDATED, &edited, now)
            .await?;
        self.announce(Live::updated(&edited, Some(mark)), origin)
            .await;
        Ok(edited)
    }

    /// Delete message `message_id` for `actor`: its author may, and so may
    /// anyone when `may_moderate` (the caller's rule: a holder of the
    /// group's `moderate`, for a channel). Deleting a tombstone again
    /// changes nothing and fans out nothing.
    pub async fn delete(
        &self,
        actor: &Actor,
        message_id: &str,
        may_moderate: bool,
        origin: Option<&Origin>,
    ) -> Result<Deleted, MessageError> {
        let message = self.message(message_id).await?;
        if message.author != *actor && !may_moderate {
            return Err(MessageError::Forbidden(MAY_NOT_DELETE));
        }
        if message.is_deleted() {
            return Ok(Deleted::Already(Box::new(message)));
        }
        let m = self.messages;
        let _turn = m.locks.lock(self.scope.log_key()).await;
        // A tombstone holds no uploads: the sweeper is told to recheck the
        // message's, ahead of the write in case its later word is lost.
        let held = message.author.is_local_to(&m.home) && !message.doc.attachments.is_empty();
        if held {
            let holder = Holder::Message {
                id: message.id.as_str(),
                scope: self.scope.log_key(),
            };
            m.uploads
                .release_holder(holder, &[], m.now().saturating_add(STALE_SECS))
                .await?;
        }
        let mark = self.take_position().await?;
        let now = m.now();
        let Some(gone) = m.store.tombstone(&message.id, now).await? else {
            // Deleted meanwhile, by another process: nothing more to do.
            return Ok(Deleted::Already(Box::new(self.message(message_id).await?)));
        };
        if held {
            self.dropped(gone.id.as_str(), &[], now).await;
        }
        self.record(mark.seq, event_kind::DELETED, &gone, now)
            .await?;
        self.announce(Live::deleted(&gone, Some(mark)), origin)
            .await;
        Ok(Deleted::Now)
    }

    /// Tell the sweeper that message `id` may have dropped some of its
    /// uploads (all but `kept`), to recheck them now. Already told to
    /// recheck them shortly before the write, so a failure here only
    /// delays their removal.
    async fn dropped(&self, id: &str, kept: &[String], now: i64) {
        let holder = Holder::Message {
            id,
            scope: self.scope.log_key(),
        };
        if let Err(e) = self
            .messages
            .uploads
            .release_holder(holder, kept, now)
            .await
        {
            tracing::warn!(error = %e, message = id, "releasing a message's uploads failed");
        }
    }

    /// Record the edit or delete (`kind`) of `message` at position `seq`,
    /// and take it back if the log was closed meanwhile (`404`).
    async fn record(
        &self,
        seq: i64,
        kind: &'static str,
        message: &StoredMessage,
        now: i64,
    ) -> Result<(), MessageError> {
        let (store, key) = (&self.messages.store, self.scope.log_key());
        store
            .insert_event(
                (key, self.scope.group_key()),
                self.guarded,
                seq,
                kind,
                &message.id,
                now,
            )
            .await?;
        if !self.still_open().await? {
            store.remove_event(key, seq).await?;
            return Err(self.gone());
        }
        Ok(())
    }
}
