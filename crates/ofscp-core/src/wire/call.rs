//! Real-time calls (spec §9): the call summary a `call` channel carries,
//! and the `calls` discovery capability.

use serde::{Deserialize, Serialize};

use super::{Timestamp, open_enum};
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
/// `active`.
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

/// `capabilities.calls` in discovery (§9.1): present when the provider
/// hosts calls, with at least one of `mesh` and `sfu`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
