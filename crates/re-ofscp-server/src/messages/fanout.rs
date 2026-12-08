//! Live delivery of a log's events (§7.1): what the message operations
//! hand to the WebSocket layer, under the log's lock, once a change is
//! committed.
//!
//! The implementation (`ws::live`) delivers a channel's events only to the
//! subscribers who can read the channel at that moment, which closes the
//! window between a revoking commit and the hold its follower places on a
//! subscription (decision 0010).
//!
//! [`Live`] holds the channel events and a DM log's ([`Scope::Dm`],
//! docs/decisions/0036): a DM's create, edit and delete are each a
//! `dm.message` carrying the message as it now stands (§7.4 *Edits and
//! deletes are re-sent as `dm.message`*). DM reactions (`dm.reaction`)
//! come with the DM reaction routes, so the reaction constructors answer
//! `None` for a DM scope.

use std::future::Future;
use std::pin::Pin;

use ofscp_core::ws::{
    ChannelMessage, ChannelTyping, DmMessage, MessageDeleted, ReactionAdded, ReactionRemoved,
};
use ofscp_core::{Actor, DmId, LocalId};
use serde_json::Value;

use super::model::{StoredMessage, StoredReaction};
use super::pager::{self, CursorKind};
use super::scope::Scope;
use crate::timefmt;
use crate::ws::ConnId;

/// One live event of a channel.
#[derive(Debug, Clone, PartialEq)]
pub enum Live {
    /// `message.created`.
    Created(ChannelMessage),
    /// `message.updated`.
    Updated(ChannelMessage),
    /// `message.deleted`.
    Deleted(MessageDeleted),
    /// `reaction.added`.
    ReactionAdded(ReactionAdded),
    /// `reaction.removed`.
    ReactionRemoved(ReactionRemoved),
    /// `channel.typing`.
    Typing(ChannelTyping),
    /// `dm.message`: a DM created, edited or deleted.
    DmMessage(DmMessage),
}

impl Live {
    /// The event type.
    pub fn kind(&self) -> &'static str {
        match self {
            Live::Created(_) => "message.created",
            Live::Updated(_) => "message.updated",
            Live::Deleted(_) => "message.deleted",
            Live::ReactionAdded(_) => "reaction.added",
            Live::ReactionRemoved(_) => "reaction.removed",
            Live::Typing(_) => "channel.typing",
            Live::DmMessage(_) => "dm.message",
        }
    }

    /// The event's `data`.
    pub fn data(&self) -> Value {
        let encoded = match self {
            Live::Created(d) | Live::Updated(d) => serde_json::to_value(d),
            Live::Deleted(d) => serde_json::to_value(d),
            Live::ReactionAdded(d) => serde_json::to_value(d),
            Live::ReactionRemoved(d) => serde_json::to_value(d),
            Live::Typing(d) => serde_json::to_value(d),
            Live::DmMessage(d) => serde_json::to_value(d),
        };
        // These are plain data structs: serializing them cannot fail.
        encoded.unwrap_or(Value::Null)
    }

    /// `message.created` for `m`, with the timeline cursor of position
    /// `seq` when it is a timeline event; `dm.message` for a DM.
    pub fn created(m: &StoredMessage, seq: Option<i64>) -> Live {
        match &m.scope {
            Scope::Channel {
                group_id,
                channel_id,
            } => Live::Created(channel_message(group_id, channel_id, m, seq)),
            Scope::Dm { dm_id } => dm_message(dm_id, m, seq),
        }
    }

    /// `message.updated` for `m`, as [`Live::created`].
    pub fn updated(m: &StoredMessage, seq: Option<i64>) -> Live {
        match &m.scope {
            Scope::Channel {
                group_id,
                channel_id,
            } => Live::Updated(channel_message(group_id, channel_id, m, seq)),
            Scope::Dm { dm_id } => dm_message(dm_id, m, seq),
        }
    }

    /// `message.deleted` for the tombstone `m`, as [`Live::created`]: a
    /// DM's tombstone is re-sent whole as `dm.message`.
    pub fn deleted(m: &StoredMessage, seq: Option<i64>) -> Live {
        match &m.scope {
            Scope::Channel {
                group_id,
                channel_id,
            } => Live::Deleted(MessageDeleted {
                group_id: group_id.clone(),
                channel_id: channel_id.clone(),
                cursor: seq.map(|s| pager::encode_cursor(CursorKind::Timeline, s)),
                message_id: m.id.clone(),
                deleted_at: m.deleted_at.map(timefmt::timestamp),
            }),
            Scope::Dm { dm_id } => dm_message(dm_id, m, seq),
        }
    }

    /// `reaction.added` for `r`, in `scope`. `None` for a DM scope.
    pub fn reaction_added(scope: &Scope, r: &StoredReaction) -> Option<Live> {
        let (group_id, channel_id) = scope.as_channel()?;
        Some(Live::ReactionAdded(ReactionAdded {
            group_id: group_id.clone(),
            channel_id: channel_id.clone(),
            reaction: r.to_wire(),
        }))
    }

    /// `reaction.removed` of `author`'s `key` on `message_id`, in `scope`.
    /// `None` for a DM scope.
    pub fn reaction_removed(
        scope: &Scope,
        message_id: &LocalId,
        key: &str,
        author: &Actor,
    ) -> Option<Live> {
        let (group_id, channel_id) = scope.as_channel()?;
        Some(Live::ReactionRemoved(ReactionRemoved {
            group_id: group_id.clone(),
            channel_id: channel_id.clone(),
            message_id: message_id.clone(),
            key: key.to_owned(),
            author: author.clone(),
        }))
    }
}

/// The `message.created` / `message.updated` data for `m`, a message of
/// channel `channel_id` in group `group_id`, with the timeline cursor of
/// position `seq` when it is a timeline event.
fn channel_message(
    group_id: &LocalId,
    channel_id: &LocalId,
    m: &StoredMessage,
    seq: Option<i64>,
) -> ChannelMessage {
    ChannelMessage {
        group_id: group_id.clone(),
        channel_id: channel_id.clone(),
        cursor: seq.map(|s| pager::encode_cursor(CursorKind::Timeline, s)),
        message: Box::new(m.to_wire()),
    }
}

/// The `dm.message` for `m`, a message of conversation `dm_id`, as
/// [`channel_message`].
fn dm_message(dm_id: &DmId, m: &StoredMessage, seq: Option<i64>) -> Live {
    Live::DmMessage(DmMessage {
        dm_id: dm_id.clone(),
        cursor: seq.map(|s| pager::encode_cursor(CursorKind::Timeline, s)),
        message: Box::new(m.to_wire()),
    })
}

/// The WebSocket command that caused an event: its connection gets its
/// own copy carrying the command's `id` as `correlationId` (§7.1), whether
/// or not it is subscribed to the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The requesting connection.
    pub conn: ConnId,
    /// The command's `id`.
    pub correlation_id: String,
}

/// Boxed future returned by [`Fanout::deliver`].
pub type FanoutFuture<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// Delivers a log's live events.
pub trait Fanout: Send + Sync {
    /// Deliver `live`, an event of the log `scope`, and to `origin`. For a
    /// channel, only to those of the channel's subscribers who can read it
    /// now. Called with the log's lock held, in timeline order.
    fn deliver<'a>(
        &'a self,
        scope: &'a Scope,
        live: Live,
        origin: Option<&'a Origin>,
    ) -> FanoutFuture<'a>;

    /// Send `live`, an answer of the log `scope` that changed nothing (a
    /// repeated add, a remove that removed nothing, §7.1), to `origin`
    /// alone, correlated with its command and never fanned out. Called
    /// with the log's lock held at the moment the state it reports was
    /// found, so it is ordered on that connection as a change taking
    /// effect then: after every earlier event of the log, before every
    /// later one (lost-conn/ofscp#63, Q104). A copy for a held
    /// subscription waits with that subscription's other events.
    fn answer(&self, scope: &Scope, live: Live, origin: &Origin);
}
