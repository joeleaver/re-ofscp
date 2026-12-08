//! The call commands and events (spec §9.3–§9.8).
//!
//! A command's shape is checked while decoding, as `ws/call-*.json` checks
//! it, so a provider answers a malformed one with `bad_request` before
//! anything else (§9.3): a join with both targets or neither, `deafened`
//! without `muted`, a signal whose parts do not fit its `kind`.

use serde::{Deserialize, Serialize};

use crate::wire::{
    Call, CallParticipant, CallScopeIds, RawSignal, SessionId, Signal, SignalPeer, Timestamp,
    open_enum, some,
};
use crate::{Actor, DmId, LocalId};

/// What a `call.join` joins (§9.3, §9.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallTarget {
    /// A `call` channel's call, started if there is none.
    Channel {
        /// The group.
        group_id: LocalId,
        /// The channel.
        channel_id: LocalId,
    },
    /// A conversation's direct call, ringing the callee if there is none.
    Direct {
        /// The conversation.
        dm_id: DmId,
        /// The other participant, as the caller names them.
        to: Option<Actor>,
    },
}

/// `call.join` (§9.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCallJoin", into = "RawCallJoin")]
pub struct CallJoin {
    /// What to join.
    pub target: CallTarget,
    /// Join muted.
    pub muted: Option<bool>,
    /// Join deafened (then `muted` is `Some(true)`).
    pub deafened: Option<bool>,
    /// Join with the camera on.
    pub camera: Option<bool>,
    /// A direct call's video hint (§9.7).
    pub video: Option<bool>,
    /// The session to resume after a dropped connection (§9.3).
    pub resume: Option<SessionId>,
}

/// The wire form of `call.join`. A present member must hold a value: the
/// schema gives `null` no meaning, so it is refused rather than read as
/// absent (a `null` `dmId` beside a channel would otherwise pass as a
/// channel join).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCallJoin {
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    group_id: Option<LocalId>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    channel_id: Option<LocalId>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    dm_id: Option<DmId>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    to: Option<Actor>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    muted: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    deafened: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    camera: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    video: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    resume: Option<SessionId>,
}

/// Why a received call command was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidCallCommand {
    /// Not exactly one of `{groupId, channelId}` and `{dmId}`.
    #[error("a join names a channel (groupId and channelId) or a dmId, never both")]
    Target,
    /// `deafened: true` without `muted: true` (§9.5).
    #[error("deafened needs muted in the same command")]
    DeafenedUnmuted,
}

/// `deafened: true` needs `muted: true` beside it (§9.5).
fn check_deafened(muted: Option<bool>, deafened: Option<bool>) -> Result<(), InvalidCallCommand> {
    if deafened == Some(true) && muted != Some(true) {
        Err(InvalidCallCommand::DeafenedUnmuted)
    } else {
        Ok(())
    }
}

impl TryFrom<RawCallJoin> for CallJoin {
    type Error = InvalidCallCommand;

    fn try_from(raw: RawCallJoin) -> Result<Self, Self::Error> {
        // `to` only means something for a direct call (§9.7); the schema
        // leaves it unconstrained beside a channel, so it is ignored there.
        let target = match (raw.group_id, raw.channel_id, raw.dm_id) {
            (Some(group_id), Some(channel_id), None) => CallTarget::Channel {
                group_id,
                channel_id,
            },
            (None, None, Some(dm_id)) => CallTarget::Direct { dm_id, to: raw.to },
            _ => return Err(InvalidCallCommand::Target),
        };
        check_deafened(raw.muted, raw.deafened)?;
        Ok(Self {
            target,
            muted: raw.muted,
            deafened: raw.deafened,
            camera: raw.camera,
            video: raw.video,
            resume: raw.resume,
        })
    }
}

impl From<CallJoin> for RawCallJoin {
    fn from(join: CallJoin) -> Self {
        let (group_id, channel_id, dm_id, to) = match join.target {
            CallTarget::Channel {
                group_id,
                channel_id,
            } => (Some(group_id), Some(channel_id), None, None),
            CallTarget::Direct { dm_id, to } => (None, None, Some(dm_id), to),
        };
        Self {
            group_id,
            channel_id,
            dm_id,
            to,
            muted: join.muted,
            deafened: join.deafened,
            camera: join.camera,
            video: join.video,
            resume: join.resume,
        }
    }
}

/// The data of `call.leave`, `call.left`, `call.decline` and
/// `call.declined`: one call, by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRef {
    /// The call's id.
    pub call: LocalId,
}

/// `call.update` (§9.5): your own participant state. Fields left `None`
/// are unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawCallUpdate", into = "RawCallUpdate")]
pub struct CallUpdate {
    /// The call.
    pub call: LocalId,
    /// Sending no audio.
    pub muted: Option<bool>,
    /// Playing no audio (then `muted` is `Some(true)`).
    pub deafened: Option<bool>,
    /// Sending a camera track.
    pub camera: Option<bool>,
    /// Sending a screen share.
    pub screen: Option<bool>,
}

/// The wire form of `call.update`; `null` is refused as for `call.join`.
#[derive(Clone, Serialize, Deserialize)]
struct RawCallUpdate {
    call: LocalId,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    muted: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    deafened: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    camera: Option<bool>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    screen: Option<bool>,
}

impl TryFrom<RawCallUpdate> for CallUpdate {
    type Error = InvalidCallCommand;

    fn try_from(raw: RawCallUpdate) -> Result<Self, Self::Error> {
        check_deafened(raw.muted, raw.deafened)?;
        Ok(Self {
            call: raw.call,
            muted: raw.muted,
            deafened: raw.deafened,
            camera: raw.camera,
            screen: raw.screen,
        })
    }
}

impl From<CallUpdate> for RawCallUpdate {
    fn from(u: CallUpdate) -> Self {
        Self {
            call: u.call,
            muted: u.muted,
            deafened: u.deafened,
            camera: u.camera,
            screen: u.screen,
        }
    }
}

/// `call.signal` as a client sends it (§9.4): one signal to one
/// participant, or to the host's forwarding unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSignalCommand", into = "RawSignalCommand")]
pub struct CallSignal {
    /// The call.
    pub call: LocalId,
    /// Where it goes.
    pub to: SignalPeer,
    /// The signal.
    pub signal: Signal,
}

#[derive(Clone, Serialize, Deserialize)]
struct RawSignalCommand {
    call: LocalId,
    to: SignalPeer,
    #[serde(flatten)]
    signal: RawSignal,
}

impl TryFrom<RawSignalCommand> for CallSignal {
    type Error = crate::wire::InvalidSignal;

    fn try_from(raw: RawSignalCommand) -> Result<Self, Self::Error> {
        Ok(Self {
            call: raw.call,
            to: raw.to,
            signal: raw.signal.try_into()?,
        })
    }
}

impl From<CallSignal> for RawSignalCommand {
    fn from(s: CallSignal) -> Self {
        Self {
            call: s.call,
            to: s.to,
            signal: s.signal.into(),
        }
    }
}

/// `call.signal` as a provider delivers it (§9.4): to this connection
/// alone, from a participant or the forwarding unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSignalEvent", into = "RawSignalEvent")]
pub struct CallSignalEvent {
    /// The call.
    pub call: LocalId,
    /// Who sent it.
    pub from: SignalPeer,
    /// The sender's user, when it is a participant.
    pub from_user: Option<Actor>,
    /// The signal.
    pub signal: Signal,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSignalEvent {
    call: LocalId,
    from: SignalPeer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_user: Option<Actor>,
    #[serde(flatten)]
    signal: RawSignal,
}

impl TryFrom<RawSignalEvent> for CallSignalEvent {
    type Error = crate::wire::InvalidSignal;

    fn try_from(raw: RawSignalEvent) -> Result<Self, Self::Error> {
        Ok(Self {
            call: raw.call,
            from: raw.from,
            from_user: raw.from_user,
            signal: raw.signal.try_into()?,
        })
    }
}

impl From<CallSignalEvent> for RawSignalEvent {
    fn from(s: CallSignalEvent) -> Self {
        Self {
            call: s.call,
            from: s.from,
            from_user: s.from_user,
            signal: s.signal.into(),
        }
    }
}

/// `call.updated` (§9.5): your participant state as it now stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallUpdated {
    /// The call.
    pub call: LocalId,
    /// You, in it.
    pub participant: CallParticipant,
}

/// The data of `call.started` (§9.8) and `call.ring` (§9.7).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CallEvent {
    /// The call.
    pub call: Call,
}

open_enum! {
    /// Why a call ended (§9.8).
    pub enum CallEndReason {
        /// The last participant left.
        Empty = "empty",
        /// A direct call's other participant left.
        Left = "left",
        /// A moderator ended it, or its channel went away.
        Ended = "ended",
        /// The callee declined.
        Declined = "declined",
        /// The caller gave up before an answer.
        Cancelled = "cancelled",
        /// No one answered in time.
        Missed = "missed",
    }
}

/// `call.ended` (§9.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallEnded {
    /// The call that ended.
    pub call_id: LocalId,
    /// What it belonged to.
    #[serde(flatten)]
    pub scope: CallScopeIds,
    /// When.
    pub ended_at: Timestamp,
    /// Why.
    pub reason: CallEndReason,
    /// Who ended it: present for `left` and `declined`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_by: Option<Actor>,
    /// How long it lasted, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
}

open_enum! {
    /// What happened to a participant (§9.8).
    pub enum ParticipantChange {
        /// It joined.
        Joined = "joined",
        /// Its state changed.
        Updated = "updated",
        /// It left.
        Left = "left",
    }
}

open_enum! {
    /// Why a participant left (§9.8).
    pub enum ParticipantLeftReason {
        /// It left.
        Left = "left",
        /// Its connection dropped and did not resume in time.
        Disconnected = "disconnected",
        /// It joined another call.
        Switched = "switched",
        /// A moderator removed it.
        Removed = "removed",
        /// A moderator moved it to another call channel.
        Moved = "moved",
        /// It lost access to the channel or conversation.
        Access = "access",
        /// The call ended.
        Ended = "ended",
    }
}

/// `call.participant` (§9.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallParticipantEvent {
    /// The call.
    pub call_id: LocalId,
    /// What it belongs to.
    #[serde(flatten)]
    pub scope: CallScopeIds,
    /// What happened.
    pub state: ParticipantChange,
    /// The participant, as it now stands (as it last stood, if it left).
    pub participant: CallParticipant,
    /// Why it left: present when `state` is `left`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ParticipantLeftReason>,
    /// The channel it was moved to: present for `moved`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<LocalId>,
    /// The moderator: present for `moved` and `removed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<Actor>,
    /// Whether this `updated` is the one a resume emits (§9.3,
    /// lost-conn/ofscp#74): sent as `resumed: true`, absent otherwise. An
    /// event, so read leniently: the schema refuses `resumed` on any other
    /// `state`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub resumed: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}
