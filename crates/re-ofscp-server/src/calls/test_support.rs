//! Shared fixtures for the machine's unit tests: actors, ids, times,
//! join requests, a state fingerprint, and a compact description of the
//! effects a step returns.

use std::num::NonZeroU32;
use std::time::Duration;

use ofscp_core::wire::{CallScope, SessionId, Timestamp, TopologyCaps};
use ofscp_core::ws::Event;
use ofscp_core::{Actor, DmId, LocalId};

use super::call_limit::CallLimitAt;
use super::events::{Audience, Effect};
use super::join::{Admission, ChannelAccess, JoinFlags, JoinRequest, Joined, RingCheck};
use super::policy::{DEFAULT_GRACE, FreshIds, Policy};
use super::state::Calls;
use crate::ws::ConnId;

pub const GROUP: &str = "grp_1";
pub const VOICE: &str = "chn_voice";
pub const LOUNGE: &str = "chn_lounge";

/// An actor from its canonical form.
pub fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

/// A local id.
pub fn id(s: &str) -> LocalId {
    LocalId::new(s).unwrap()
}

/// A session id.
pub fn sid(s: &str) -> SessionId {
    SessionId::new(s).unwrap()
}

/// A connection.
pub fn conn(n: u64) -> ConnId {
    ConnId(n)
}

/// `secs` seconds after a fixed instant.
pub fn t(secs: i64) -> Timestamp {
    Timestamp::from_second(1_796_659_200 + secs).unwrap()
}

/// Mesh at the spec's ceiling (8 participants, 4 video tracks).
pub fn mesh() -> TopologyCaps {
    TopologyCaps {
        max_participants: 8,
        max_video_tracks: 4,
    }
}

/// Caps of `participants` and `video`.
pub fn caps(participants: u32, video: u32) -> TopologyCaps {
    TopologyCaps {
        max_participants: participants,
        max_video_tracks: video,
    }
}

/// The ring time the fixtures use.
pub const RING: u32 = 45;

/// A machine offering only mesh at `caps`, with direct calls.
pub fn machine_with(caps: TopologyCaps) -> Calls {
    Calls::new(Policy::new(Some(caps), None, NonZeroU32::new(RING), DEFAULT_GRACE).unwrap())
}

/// A machine offering mesh at the spec's ceiling, with direct calls.
pub fn machine() -> Calls {
    machine_with(mesh())
}

/// Mints `call_N` and `cps_N`, like the shell's generator.
#[derive(Default)]
pub struct Ids(u32);

impl Ids {
    pub fn next(&mut self) -> FreshIds {
        self.0 += 1;
        FreshIds {
            call: id(&format!("call_{}", self.0)),
            session: sid(&format!("cps_{}", self.0)),
        }
    }
}

/// Channel access that admits, with an optional `callLimit` read at the
/// channel's first revision.
pub fn allowed(call_limit: Option<u32>, exceed: bool) -> ChannelAccess {
    allowed_at(call_limit, exceed, 0)
}

/// [`allowed`], with the limit read at channel revision `revision`.
pub fn allowed_at(call_limit: Option<u32>, exceed: bool, revision: i64) -> ChannelAccess {
    ChannelAccess::Allowed {
        exceed_call_limit: exceed,
        call_limit: limit_at(call_limit, revision),
    }
}

/// A `callLimit` as of channel revision `revision`.
pub fn limit_at(call_limit: Option<u32>, revision: i64) -> CallLimitAt {
    CallLimitAt::new(call_limit.and_then(NonZeroU32::new), revision)
}

/// The scope of a channel of `GROUP`.
pub fn scope(channel: &str) -> CallScope {
    CallScope::Channel {
        group_id: id(GROUP),
        channel_id: id(channel),
    }
}

/// A `call.join` for a channel of `GROUP`.
pub fn channel_req(who: &str, c: u64, channel: &str, access: ChannelAccess) -> JoinRequest {
    JoinRequest {
        actor: actor(who),
        conn: conn(c),
        admission: Admission::Channel {
            group_id: id(GROUP),
            channel_id: id(channel),
            access,
        },
        flags: JoinFlags::default(),
        resume: None,
    }
}

/// The conversation between two actors.
pub fn dm(a: &str, b: &str) -> DmId {
    DmId::derive(&actor(a), &actor(b))
}

/// A `call.join` for a direct call, `callee` being what the ring check
/// resolved.
pub fn direct_req(who: &str, c: u64, dm_id: DmId, callee: Option<&str>) -> JoinRequest {
    JoinRequest {
        actor: actor(who),
        conn: conn(c),
        admission: Admission::Direct {
            dm_id,
            ring: callee.map_or(RingCheck::Unknown, |c| RingCheck::Callee(actor(c))),
        },
        flags: JoinFlags::default(),
        resume: None,
    }
}

/// The machine's tests drive joins through this.
pub struct Harness {
    pub calls: Calls,
    pub ids: Ids,
}

impl Harness {
    pub fn new() -> Self {
        Self::with(machine())
    }

    pub fn with(calls: Calls) -> Self {
        Self {
            calls,
            ids: Ids::default(),
        }
    }

    /// Join with no rate limit.
    pub fn join(&mut self, req: JoinRequest, now: Timestamp) -> Result<Joined, super::CallError> {
        let ids = self.ids.next();
        self.calls.join(req, ids, now, |_| Ok(()))
    }

    /// Join a channel of `GROUP` with default access, expecting success.
    pub fn enter(&mut self, who: &str, c: u64, channel: &str, now: Timestamp) -> Joined {
        self.join(channel_req(who, c, channel, allowed(None, false)), now)
            .unwrap()
    }

    /// A deterministic picture of the whole machine, for "a refusal
    /// changes nothing".
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.calls)
    }
}

/// A deterministic picture of the whole machine.
pub fn fingerprint(calls: &Calls) -> String {
    let mut live: Vec<String> = calls.calls.values().map(|c| format!("{c:?}")).collect();
    live.sort();
    let mut scopes: Vec<String> = calls
        .by_scope
        .iter()
        .map(|(k, v)| format!("{k:?}={v:?}"))
        .collect();
    scopes.sort();
    let mut actors: Vec<String> = calls
        .by_actor
        .iter()
        .map(|(k, v)| format!("{k}={v:?}"))
        .collect();
    actors.sort();
    format!("{live:?}\n{scopes:?}\n{actors:?}\n{}", calls.generation)
}

/// The emitted events of `effects`, in order.
pub fn events(effects: &[Effect]) -> Vec<&Event> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::Emit { event, .. } => Some(&**event),
            _ => None,
        })
        .collect()
}

/// One line per effect, for compact assertions:
/// `started`, `ring`, `joined alice@a.com`, `updated alice@a.com`,
/// `left alice@a.com switched`, `ended empty`, `grace cps_1`, `ring-timer`,
/// `covered ConnId(3)`, `moved`, `ring-started`, `ring-ended missed`.
pub fn describe(effects: &[Effect]) -> Vec<String> {
    effects.iter().map(describe_one).collect()
}

fn describe_one(effect: &Effect) -> String {
    match effect {
        Effect::Emit { event, .. } => match &**event {
            Event::CallStarted(_) => "started".to_owned(),
            Event::CallRing(_) => "ring".to_owned(),
            Event::CallParticipant(p) => {
                let mut s = format!("{} {}", p.state.as_str(), p.participant.user);
                if let Some(r) = &p.reason {
                    s.push(' ');
                    s.push_str(r.as_str());
                }
                s
            }
            Event::CallEnded(e) => format!("ended {}", e.reason.as_str()),
            other => format!("unexpected {other:?}"),
        },
        Effect::ScheduleGrace { session, after, .. } => {
            assert_eq!(*after, DEFAULT_GRACE);
            format!("grace {session}")
        }
        Effect::ScheduleRing { after, .. } => {
            assert_eq!(*after, Duration::from_secs(u64::from(RING)));
            "ring-timer".to_owned()
        }
        Effect::Moved { .. } => "moved".to_owned(),
        Effect::Covered { conn, .. } => format!("covered {conn:?}"),
        Effect::RingStarted { rings_for, .. } => {
            assert_eq!(*rings_for, Duration::from_secs(u64::from(RING)));
            "ring-started".to_owned()
        }
        Effect::RingEnded { outcome, .. } => format!("ring-ended {outcome:?}").to_lowercase(),
    }
}

/// The audience of the effect at `index`.
pub fn audience(effects: &[Effect], index: usize) -> &Audience {
    match &effects[index] {
        Effect::Emit { audience, .. } => audience,
        other => panic!("not an emit: {other:?}"),
    }
}

/// A channel audience's participant connections.
pub fn conns(audience: &Audience) -> Vec<u64> {
    match audience {
        Audience::Channel { participants, .. } => participants.iter().map(|c| c.0).collect(),
        Audience::Actors(_) => panic!("not a channel audience"),
    }
}
