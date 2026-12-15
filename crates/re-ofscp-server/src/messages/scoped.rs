//! The message log of one [`Scope`], with no access checks: the core that
//! channel messages (`ops.rs`, `reactions.rs`, `timeline.rs`) and direct
//! messages (docs/decisions/0036) share.
//!
//! A [`ScopedLog`] takes parameters its caller has already authorized:
//! the caller decides who may read the log, post in it, reply in it, and
//! moderate it (§11.3 and the group permissions, for a channel), and only
//! then calls in. What every log shares stays here: positions and the
//! pending create, ordinals (§7.7), idempotency, edit windows, tombstones,
//! reactions, paging and replay, and the fan-out of each change under the
//! log's lock.
//!
//! * `scoped.rs`: the handle, opening the log, and lookups.
//! * `scoped_write.rs`: creates, edits and deletes.
//! * `scoped_reactions.rs`: adding and removing reactions.
//! * `scoped_read.rs`: history, replies, reaction listings and replay.

use ofscp_core::wire::MessageType;
use ofscp_core::{Actor, Authority, LocalId};

use super::error::MessageError;
use super::model::{MessageDoc, StoredMessage};
use super::scope::Scope;
use super::{Messages, log};

pub(super) const NO_MESSAGE: &str = "no such message";

/// A checked new message, ready to be written: everything the caller's
/// rules require of it was checked already.
#[derive(Debug, Clone)]
pub struct Draft<'a> {
    /// The canonical author.
    pub actor: &'a Actor,
    /// Its type.
    pub kind: &'a MessageType,
    /// Its idempotency key (§7.1), if the create carried one.
    pub client_message_id: Option<&'a str>,
    /// What it replies to, if anything.
    pub parent: Option<Parent>,
    /// The checked body.
    pub doc: &'a MessageDoc,
}

/// The parent of a reply.
///
/// A channel reply's parent is always a message of the same channel
/// (§7.2; lost-conn/ofscp#34), and so is a DM reply to a message this
/// provider holds. A DM reply may also name a parent only the
/// counterparty's provider holds (§7.4 *Replies*; docs/decisions/0036).
#[derive(Debug, Clone, PartialEq)]
pub enum Parent {
    /// A message of the same log: the reply takes its next reply position.
    InLog(Box<StoredMessage>),
    /// A DM message another provider holds, `id` there: never looked up.
    /// The reply is a top-level row of the log, its reference kept in its
    /// body ([`MessageDoc::reference`](super::model::MessageDoc)) and
    /// indexed by [`foreign_parent_key`].
    Foreign {
        /// The provider holding the parent.
        provider: Authority,
        /// The parent's id there.
        id: LocalId,
    },
}

impl Parent {
    /// Its author, when the parent is held here.
    pub fn author(&self) -> Option<&Actor> {
        match self {
            Parent::InLog(m) => Some(&m.author),
            Parent::Foreign { .. } => None,
        }
    }
}

/// The `Message.foreign_parent` of a reply in log `log_key` to message
/// `id` held by `provider` (docs/decisions/0036).
pub fn foreign_parent_key(log_key: &str, provider: &Authority, id: &str) -> String {
    format!("{log_key} {provider} {id}")
}

/// The message log of one scope. See the module documentation: nothing
/// here checks who may do what.
#[derive(Debug, Clone, Copy)]
pub struct ScopedLog<'a> {
    pub(super) messages: &'a Messages,
    pub(super) scope: &'a Scope,
    /// The actors every write that adds a row to the log is guarded on
    /// (`Ql::guarded_on`): a DM's participants, of which the database
    /// guards the local guests (docs/decisions/0040, *Which writes are
    /// guarded*). A `dmId` is a one-way hash, so nothing in a write's text
    /// names them.
    pub(super) guarded: &'a [String],
}

impl Messages {
    /// The log of `scope`, for a caller that has authorized what it does
    /// there (see [`ScopedLog`]).
    pub fn in_scope<'a>(&'a self, scope: &'a Scope) -> ScopedLog<'a> {
        self.in_scope_guarded(scope, &[])
    }

    /// The log of `scope`, its writes guarded on `guarded` (canonical
    /// actors; see [`ScopedLog`]). The DM layer passes a conversation's
    /// two participants.
    pub fn in_scope_guarded<'a>(
        &'a self,
        scope: &'a Scope,
        guarded: &'a [String],
    ) -> ScopedLog<'a> {
        ScopedLog {
            messages: self,
            scope,
            guarded,
        }
    }
}

impl ScopedLog<'_> {
    /// The scope.
    pub fn scope(&self) -> &Scope {
        self.scope
    }

    /// The `404` of a log that is gone.
    pub(super) fn gone(&self) -> MessageError {
        MessageError::NotFound(self.scope.missing())
    }

    /// Message `message_id` of the log, a tombstone too: `404` if there is
    /// none.
    pub async fn message(&self, message_id: &str) -> Result<StoredMessage, MessageError> {
        self.messages
            .store
            .message(self.scope.log_key(), message_id)
            .await?
            .ok_or(MessageError::NotFound(NO_MESSAGE))
    }

    /// The message `actor` already created here with `client_message_id`
    /// (§7.1 step 4), if any.
    pub async fn duplicate(
        &self,
        actor: &Actor,
        client_message_id: &str,
    ) -> Result<Option<StoredMessage>, MessageError> {
        Ok(self
            .messages
            .store
            .by_client_key(self.scope.log_key(), actor, client_message_id)
            .await?)
    }

    /// Make sure the log is open. A channel log this call opened must
    /// belong to a channel that still exists: a channel deleted before its
    /// first message never had a log to close (`log.rs`). A DM log just
    /// opens: a conversation consults no group, and its log is never
    /// closed (docs/decisions/0036).
    pub(super) async fn ensure_log(&self) -> Result<(), MessageError> {
        let db = self.messages.store.db();
        let key = self.scope.log_key();
        match log::read(db, key).await? {
            log::LogState::Open { .. } => return Ok(()),
            log::LogState::Closed => return Err(self.gone()),
            log::LogState::Absent => {}
        }
        if !matches!(
            log::open(db, self.scope.group_key(), key, self.guarded).await?,
            log::LogState::Open { .. }
        ) {
            return Err(self.gone());
        }
        if let Scope::Channel {
            group_id,
            channel_id,
        } = self.scope
        {
            let owner = self
                .messages
                .groups
                .channel_group(channel_id.as_str())
                .await?;
            if owner.as_deref() != Some(group_id.as_str()) {
                log::close_channel(db, group_id.as_str(), channel_id.as_str()).await?;
                return Err(self.gone());
            }
        }
        Ok(())
    }

    /// The next position of the log's timeline: `404` once the log is
    /// closed. It comes with the log's generation, for its cursor.
    pub(super) async fn take_position(&self) -> Result<super::pager::Mark, MessageError> {
        self.ensure_log().await?;
        log::take(self.messages.store.db(), self.scope.log_key())
            .await?
            .ok_or_else(|| self.gone())
    }

    /// Whether the log is still open after a write. A delete of the
    /// channel that closed it after the write took its position may have
    /// purged before the write landed; the writer then takes its write
    /// back (the sweeper's second purge is the backstop).
    pub(super) async fn still_open(&self) -> Result<bool, MessageError> {
        Ok(matches!(
            log::read(self.messages.store.db(), self.scope.log_key()).await?,
            log::LogState::Open { .. }
        ))
    }
}
