//! The call object (spec §9.2): a call as its host holds it, its
//! participants and limits, and the call session a join answers with
//! (§9.3).

use core::fmt;

use serde::{Deserialize, Serialize};

use super::auth::REDACTED;
use super::{CallState, MetadataObject, Timestamp, open_enum};
use crate::{Actor, DmId, LocalId};

open_enum! {
    /// How a call's media flows (§9.1, §9.4).
    pub enum CallTopology {
        /// Each pair of participants keeps one peer connection.
        Mesh = "mesh",
        /// Each participant keeps one peer connection with the host's
        /// forwarding unit.
        Sfu = "sfu",
    }
}

open_enum! {
    /// A participant's role (§9.2). Call roles carry no powers.
    pub enum CallRole {
        /// In a channel call.
        Participant = "participant",
        /// The one who started a direct call.
        Caller = "caller",
        /// The one a direct call rings.
        Callee = "callee",
    }
}

/// A participant session id (§9.3): issued by the host per participation,
/// never empty and never the reserved address `sfu`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

/// The address of the host's forwarding unit in `call.signal` (§9.4), which
/// no [`SessionId`] may spell.
pub const SFU_ADDRESS: &str = "sfu";

impl SessionId {
    /// Accept `s` unless it is empty or `sfu`.
    pub fn new(s: &str) -> Result<Self, InvalidSessionId> {
        Self::try_from(s.to_owned())
    }

    /// The id as sent.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A string that cannot be a [`SessionId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a session id is non-empty and is not `sfu`")]
pub struct InvalidSessionId;

impl TryFrom<String> for SessionId {
    type Error = InvalidSessionId;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s.is_empty() || s == SFU_ADDRESS {
            Err(InvalidSessionId)
        } else {
            Ok(Self(s))
        }
    }
}

impl From<SessionId> for String {
    fn from(id: SessionId) -> Self {
        id.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a call belongs to (§9.2): a `call` channel, or a private
/// conversation. On the wire, `kind` and the ids that go with it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallScope {
    /// A channel call (`kind: "channel"`).
    Channel {
        /// The group.
        group_id: LocalId,
        /// The `call` channel.
        channel_id: LocalId,
    },
    /// A direct call (`kind: "direct"`, §9.7).
    Direct {
        /// The conversation.
        dm_id: DmId,
    },
}

/// The ids naming a call's scope on the events that carry them (§9.8): a
/// channel call's `groupId` and `channelId`, or a direct call's `dmId`.
/// Each is optional on the wire; a host sends the ones its call has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallScopeIds {
    /// A channel call's group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<LocalId>,
    /// A channel call's channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<LocalId>,
    /// A direct call's conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_id: Option<DmId>,
}

impl From<&CallScope> for CallScopeIds {
    fn from(scope: &CallScope) -> Self {
        match scope {
            CallScope::Channel {
                group_id,
                channel_id,
            } => Self {
                group_id: Some(group_id.clone()),
                channel_id: Some(channel_id.clone()),
                dm_id: None,
            },
            CallScope::Direct { dm_id } => Self {
                dm_id: Some(dm_id.clone()),
                ..Self::default()
            },
        }
    }
}

/// A call's limits (§9.2): the topology's caps, narrowed by a channel's
/// `callLimit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallLimits {
    /// The most participants at once: at least 1, since a channel's
    /// `callLimit` may be 1 (§9.2, lost-conn/ofscp#80). A topology's own
    /// caps ([`TopologyCaps`](super::TopologyCaps)) are at least 2.
    pub max_participants: u32,
    /// The most camera and screen tracks being sent at once.
    pub max_video_tracks: u32,
}

/// One participant of a call (§9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallParticipant {
    /// Its session, the address signals to it use.
    pub session: SessionId,
    /// Who.
    pub user: Actor,
    /// `participant`, `caller` or `callee`.
    pub role: CallRole,
    /// When this participation began.
    pub joined_at: Timestamp,
    /// Sending no audio. Always `true` while `deafened`.
    pub muted: bool,
    /// Playing no audio.
    pub deafened: bool,
    /// Sending a camera track.
    pub camera: bool,
    /// Sending a screen share.
    pub screen: bool,
    /// Muted by a moderator (§9.6).
    pub server_muted: bool,
    /// Deafened by a moderator (§9.6).
    pub server_deafened: bool,
}

/// A call as its host holds it (§9.2). A channel call is always `active`;
/// a direct call is `ringing` until the callee joins. Decoding refuses a
/// call whose `kind` and ids disagree, a `ringing` channel call, and a
/// call with no participants, as `defs/calls.json` does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawCall", into = "RawCall")]
pub struct Call {
    /// The call's local id.
    pub id: LocalId,
    /// What it belongs to.
    pub scope: CallScope,
    /// `ringing` or `active`.
    pub state: CallState,
    /// How its media flows.
    pub topology: CallTopology,
    /// A direct call's video hint (§9.7).
    pub video: Option<bool>,
    /// Who started it.
    pub started_by: Actor,
    /// When.
    pub started_at: Timestamp,
    /// Its limits.
    pub limits: CallLimits,
    /// Who is in it, in `joinedAt` order.
    pub participants: Vec<CallParticipant>,
    /// Extension data.
    pub metadata: Vec<MetadataObject>,
}

/// [`Call`] as it is on the wire.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCall {
    id: LocalId,
    kind: String,
    #[serde(flatten)]
    ids: CallScopeIds,
    state: CallState,
    topology: CallTopology,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    video: Option<bool>,
    started_by: Actor,
    started_at: Timestamp,
    limits: CallLimits,
    participants: Vec<CallParticipant>,
    #[serde(default)]
    metadata: Vec<MetadataObject>,
}

/// Why a received call object was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidCall {
    /// `kind` is neither `channel` nor `direct`.
    #[error("unknown call kind {0:?}")]
    Kind(String),
    /// The ids do not fit `kind`.
    #[error("a {0} call needs exactly its own ids")]
    Ids(&'static str),
    /// A channel call that is not `active`.
    #[error("a channel call is always active")]
    ChannelState,
    /// No participants.
    #[error("a call has at least one participant")]
    Empty,
}

impl TryFrom<RawCall> for Call {
    type Error = InvalidCall;

    fn try_from(raw: RawCall) -> Result<Self, Self::Error> {
        let CallScopeIds {
            group_id,
            channel_id,
            dm_id,
        } = raw.ids;
        let scope = match (raw.kind.as_str(), group_id, channel_id, dm_id) {
            ("channel", Some(group_id), Some(channel_id), None) => CallScope::Channel {
                group_id,
                channel_id,
            },
            ("direct", None, None, Some(dm_id)) => CallScope::Direct { dm_id },
            ("channel", ..) => return Err(InvalidCall::Ids("channel")),
            ("direct", ..) => return Err(InvalidCall::Ids("direct")),
            (other, ..) => return Err(InvalidCall::Kind(other.to_owned())),
        };
        if matches!(scope, CallScope::Channel { .. }) && raw.state != CallState::Active {
            return Err(InvalidCall::ChannelState);
        }
        if raw.participants.is_empty() {
            return Err(InvalidCall::Empty);
        }
        Ok(Self {
            id: raw.id,
            scope,
            state: raw.state,
            topology: raw.topology,
            video: raw.video,
            started_by: raw.started_by,
            started_at: raw.started_at,
            limits: raw.limits,
            participants: raw.participants,
            metadata: raw.metadata,
        })
    }
}

impl From<Call> for RawCall {
    fn from(call: Call) -> Self {
        let kind = match call.scope {
            CallScope::Channel { .. } => "channel",
            CallScope::Direct { .. } => "direct",
        };
        Self {
            id: call.id,
            kind: kind.to_owned(),
            ids: CallScopeIds::from(&call.scope),
            state: call.state,
            topology: call.topology,
            video: call.video,
            started_by: call.started_by,
            started_at: call.started_at,
            limits: call.limits,
            participants: call.participants,
            metadata: call.metadata,
        }
    }
}

/// The answer to a join (§9.3), carried by `call.joined` and `call.moved`
/// (§9.6): the call, the joiner's session and the ICE servers to use.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallSession {
    /// The call as it stands, the joiner included.
    pub call: Call,
    /// The joiner's session id.
    pub session: SessionId,
    /// STUN and TURN servers; TURN credentials are scoped to this
    /// participation.
    pub ice_servers: Vec<IceServer>,
}

/// One ICE server, as W3C `RTCIceServer` (`defs/common.json`). Its
/// `credential` is a secret, so `Debug` hides it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServer {
    /// One URL or several (`stun:`, `turn:`, `turns:`).
    pub urls: IceUrls,
    /// The TURN user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The TURN credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

impl fmt::Debug for IceServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IceServer")
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field("credential", &self.credential.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// An ICE server's `urls`: one string or a list, as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IceUrls {
    /// One URL.
    One(String),
    /// Several.
    Many(Vec<String>),
}

#[cfg(test)]
#[path = "call_object_tests.rs"]
mod tests;
