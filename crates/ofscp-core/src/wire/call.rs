//! Real-time calls (spec §9): the call summary a `call` channel carries,
//! and the `calls` discovery capability.

use serde::{Deserialize, Serialize};

use serde::Deserializer;

use super::common::object_only;
use super::{Call, Timestamp, open_enum, some};
use crate::{Actor, LocalId};

open_enum! {
    /// Where a call stands (§9.2). A call that ends no longer exists, so
    /// a channel with no call reads as `inactive`.
    pub enum CallState {
        /// No call (only in a channel's summary or snapshot read).
        Inactive = "inactive",
        /// A direct call that no one has answered yet (§9.7).
        Ringing = "ringing",
        /// A call in progress.
        Active = "active",
    }
}

/// The `call` member of a `call` channel (§9.6): a read-time projection
/// of the channel's call, enough for a sidebar to show who is in which
/// room. `id`, `startedAt` and `participants` are present when `state` is
/// `active`. Decoding checks neither that nor that `state` is not
/// `ringing` (which [`CallState`] can hold, for [`super::Call`]): a reader
/// tolerates a sloppy summary, and a host builds one only from its call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallSummary {
    /// `inactive` or `active`.
    pub state: CallState,
    /// The call's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<LocalId>,
    /// When it started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// Who is in it, in `joinedAt` order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participants: Option<Vec<CallSummaryParticipant>>,
}

impl CallSummary {
    /// The summary of a channel with no call.
    pub fn inactive() -> Self {
        Self {
            state: CallState::Inactive,
            id: None,
            started_at: None,
            participants: None,
        }
    }
}

/// One participant in a [`CallSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSummaryParticipant {
    /// Who.
    pub user: Actor,
    /// Sending no audio.
    pub muted: bool,
    /// Playing no audio (and muted).
    pub deafened: bool,
    /// Sending a camera track.
    pub camera: bool,
    /// Sending a screen share.
    pub screen: bool,
}

/// The answer to `GET .../channels/{channelId}/call` and
/// `GET /api/dms/{dmId}/call` (§9.2): the call, or `{"state":"inactive"}`
/// when there is none.
#[derive(Debug, Clone, PartialEq)]
pub enum CallSnapshot {
    /// The call.
    Call(Box<Call>),
    /// No call.
    Inactive,
}

impl Serialize for CallSnapshot {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Call(call) => call.serialize(s),
            Self::Inactive => CallSummary::inactive().serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for CallSnapshot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        if value.get("state").and_then(serde_json::Value::as_str) == Some("inactive") {
            Ok(Self::Inactive)
        } else {
            serde_json::from_value(value)
                .map(|call| Self::Call(Box::new(call)))
                .map_err(serde::de::Error::custom)
        }
    }
}

/// `POST .../call/participants/{userRef}/move` (§9.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallMoveRequest {
    /// The `call` channel to move the participant to.
    pub channel_id: LocalId,
}

/// `PATCH .../call/participants/{userRef}` (§9.6): at least one of the two.
/// Only an object with one of them decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallParticipantUpdate {
    /// Mute or unmute the participant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_muted: Option<bool>,
    /// Deafen or undeafen the participant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_deafened: Option<bool>,
}

impl<'de> Deserialize<'de> for CallParticipantUpdate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        /// The body's fields, read only from a map.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Fields {
            #[serde(default, deserialize_with = "some")]
            server_muted: Option<bool>,
            #[serde(default, deserialize_with = "some")]
            server_deafened: Option<bool>,
        }

        let Fields {
            server_muted,
            server_deafened,
        } = object_only(d)?;
        if server_muted.is_none() && server_deafened.is_none() {
            return Err(serde::de::Error::custom(
                "a moderation update sets serverMuted or serverDeafened",
            ));
        }
        Ok(Self {
            server_muted,
            server_deafened,
        })
    }
}

/// `capabilities.calls` in discovery (§9.1): present when the provider
/// hosts calls, with at least one of `mesh` and `sfu`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallsCapabilities {
    /// Peer-to-peer calls, and their caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<TopologyCaps>,
    /// Calls through the provider's forwarding unit, and their caps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sfu: Option<SfuCaps>,
    /// Whether it hosts direct calls (§9.7). Absent means `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_calls: Option<bool>,
    /// How long a direct call rings before it is missed, in seconds.
    /// Present when `direct_calls` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_seconds: Option<u32>,
}

/// The hard caps of a topology (§9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyCaps {
    /// The most participants at once.
    pub max_participants: u32,
    /// The most camera and screen tracks being sent at once.
    pub max_video_tracks: u32,
}

/// The caps of the `sfu` topology, and whether it takes simulcast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SfuCaps {
    /// The most participants at once.
    pub max_participants: u32,
    /// The most camera and screen tracks being sent at once.
    pub max_video_tracks: u32,
    /// Whether the forwarding unit accepts simulcast. Absent means `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulcast: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_inactive_summary_is_only_its_state() {
        let s = serde_json::to_value(CallSummary::inactive()).unwrap();
        assert_eq!(s, json!({ "state": "inactive" }));
    }

    #[test]
    fn an_active_summary_round_trips() {
        let wire = json!({
            "state": "active",
            "id": "call_7f3a",
            "startedAt": "2026-12-07T16:02:00Z",
            "participants": [
                { "user": "jane@a.com", "muted": false, "deafened": false,
                  "camera": true, "screen": false }
            ]
        });
        let s: CallSummary = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(s.state, CallState::Active);
        assert_eq!(serde_json::to_value(&s).unwrap(), wire);
    }

    #[test]
    fn the_capability_reads_the_spec_example() {
        let wire = json!({
            "mesh": { "maxParticipants": 8, "maxVideoTracks": 4 },
            "sfu": { "maxParticipants": 50, "maxVideoTracks": 25, "simulcast": true },
            "directCalls": true,
            "ringSeconds": 45
        });
        let c: CallsCapabilities = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(c.sfu.and_then(|s| s.simulcast), Some(true));
        assert_eq!(serde_json::to_value(&c).unwrap(), wire);
    }
}
