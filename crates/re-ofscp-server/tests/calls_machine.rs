//! The call state machine's output against the spec's own JSON Schemas
//! (§9.2, §9.6, §9.8): every snapshot, summary and event it produces
//! across channel calls, moderation and direct calls is what a conforming
//! host sends. Pure: no database, no sockets (docs/decisions/0028,
//! *Testing*).

mod common;

use std::num::NonZeroU32;

use common::{assert_valid, schema, schema_value};
use ofscp_core::wire::{
    CallParticipant, CallScope, CallSession, CallSnapshot, SessionId, Timestamp, TopologyCaps,
};
use ofscp_core::ws::{CallUpdate, CallUpdated, Envelope, Event};
use ofscp_core::{Actor, DmId, LocalId};
use re_ofscp_server::calls::{
    Admission, CallLimitAt, Calls, ChannelAccess, DEFAULT_GRACE, Effect, FreshIds, JoinFlags,
    JoinRequest, MoveRequest, MoveTarget, Policy, RingCheck, ServerFlags,
};
use re_ofscp_server::ws::ConnId;
use serde_json::{Value, json};

fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

fn lid(s: &str) -> LocalId {
    LocalId::new(s).unwrap()
}

fn t(secs: i64) -> Timestamp {
    Timestamp::from_second(1_796_659_200 + secs).unwrap()
}

/// Drives the machine and validates everything it emits.
struct Run {
    calls: Calls,
    next: u32,
    emitted: Vec<Value>,
    /// The generation of the last ring timer scheduled.
    ring_generation: Option<u64>,
}

impl Run {
    fn new() -> Self {
        let mesh = TopologyCaps {
            max_participants: 8,
            max_video_tracks: 4,
        };
        let policy = Policy::new(Some(mesh), None, NonZeroU32::new(45), DEFAULT_GRACE).unwrap();
        Self {
            calls: Calls::new(policy),
            next: 0,
            emitted: Vec::new(),
            ring_generation: None,
        }
    }

    fn ids(&mut self) -> FreshIds {
        self.next += 1;
        FreshIds {
            call: lid(&format!("call_{}", self.next)),
            session: SessionId::new(&format!("cps_{}", self.next)).unwrap(),
        }
    }

    /// Frame every emitted event as the shell would and keep it.
    fn take(&mut self, effects: Vec<Effect>) {
        for effect in effects {
            match effect {
                Effect::Emit { event, .. } => self.frame(*event, None),
                Effect::Moved { call, session, .. } => self.frame(
                    Event::CallMoved(CallSession {
                        call: *call,
                        session,
                        ice_servers: Vec::new(),
                    }),
                    None,
                ),
                Effect::ScheduleRing { generation, .. } => {
                    self.ring_generation = Some(generation);
                }
                Effect::ScheduleGrace { .. }
                | Effect::RingStarted { .. }
                | Effect::RingEnded { .. }
                | Effect::Covered { .. } => {}
            }
        }
    }

    fn frame(&mut self, body: Event, correlation_id: Option<String>) {
        let n = self.emitted.len();
        let envelope = Envelope {
            id: format!("evt_{n}"),
            ts: Some(t(1000)),
            correlation_id,
            body,
        };
        self.emitted
            .push(serde_json::from_str(&envelope.encode().unwrap()).unwrap());
    }

    fn join(&mut self, req: JoinRequest, now: Timestamp) -> CallSession {
        let ids = self.ids();
        let joined = self.calls.join(req, ids, now, |_| Ok(())).unwrap();
        self.take(joined.effects);
        let session = CallSession {
            call: joined.call,
            session: joined.session,
            ice_servers: Vec::new(),
        };
        self.frame(Event::CallJoined(session.clone()), Some("cli_1".into()));
        session
    }

    fn enter(&mut self, who: &str, conn: u64, channel: &str, now: i64) -> CallSession {
        let flags = JoinFlags {
            camera: true,
            ..JoinFlags::default()
        };
        self.join(
            JoinRequest {
                actor: actor(who),
                conn: ConnId(conn),
                admission: Admission::Channel {
                    group_id: lid("grp_1"),
                    channel_id: lid(channel),
                    access: ChannelAccess::Allowed {
                        exceed_call_limit: false,
                        call_limit: CallLimitAt::new(NonZeroU32::new(6), 0),
                    },
                },
                flags,
                resume: None,
            },
            t(now),
        )
    }

    fn direct(&mut self, who: &str, conn: u64, callee: Option<&str>, now: i64) -> CallSession {
        let dm_id = DmId::derive(&actor("jane@a.com"), &actor("bob@b.com"));
        let flags = JoinFlags {
            video: Some(true),
            ..JoinFlags::default()
        };
        self.join(
            JoinRequest {
                actor: actor(who),
                conn: ConnId(conn),
                admission: Admission::Direct {
                    dm_id,
                    ring: callee.map_or(RingCheck::Unknown, |c| RingCheck::Callee(actor(c))),
                },
                flags,
                resume: None,
            },
            t(now),
        )
    }

    fn updated(&mut self, call: &LocalId, participant: CallParticipant) {
        let body = Event::CallUpdated(CallUpdated {
            call: call.clone(),
            participant,
        });
        self.frame(body, Some("cli_2".into()));
    }

    /// Validate every frame against `ws/<type>.json`; the types seen.
    fn validate(&self) -> Vec<String> {
        let mut seen = Vec::new();
        for frame in &self.emitted {
            let kind = frame["type"].as_str().unwrap().to_owned();
            let file = format!("ws/{}.json", kind.replace('.', "-"));
            assert_valid(&schema(&file), frame);
            if !seen.contains(&kind) {
                seen.push(kind);
            }
        }
        seen
    }
}

#[test]
fn a_channel_calls_snapshots_summaries_and_events_match_the_schemas() {
    let mut run = Run::new();
    let call_schema = schema("call.json");
    let snapshot_schema = schema("call-snapshot-response.json");
    let summary_schema = schema_value(json!({
        "$id": "https://example.invalid/ofscp/schemas/v0.1/summary-under-test.json",
        "$ref": "./defs/calls.json#/$defs/CallSummary"
    }));
    let (g, voice, lounge) = (lid("grp_1"), lid("chn_voice"), lid("chn_lounge"));
    let scope = CallScope::Channel {
        group_id: g.clone(),
        channel_id: voice.clone(),
    };

    let inactive = serde_json::to_value(run.calls.summary(&g, &voice)).unwrap();
    assert_valid(&summary_schema, &inactive);
    let none = serde_json::to_value(CallSnapshot::Inactive).unwrap();
    assert_valid(&snapshot_schema, &none);

    let jane = run.enter("jane@a.com", 1, "chn_voice", 0);
    run.enter("bob@b.com", 2, "chn_voice", 1);
    run.enter("cat@a.com", 3, "chn_voice", 2);
    let call = run.calls.call_for(&scope).unwrap();
    assert_eq!(call.participants.len(), 3);
    assert_valid(&call_schema, &serde_json::to_value(&call).unwrap());
    let snapshot = CallSnapshot::Call(Box::new(call.clone()));
    assert_valid(&snapshot_schema, &serde_json::to_value(snapshot).unwrap());
    let active = serde_json::to_value(run.calls.summary(&g, &voice)).unwrap();
    assert_valid(&summary_schema, &active);

    let update = CallUpdate {
        call: call.id.clone(),
        muted: Some(true),
        deafened: Some(true),
        camera: None,
        screen: Some(true),
    };
    let done = run
        .calls
        .update(&actor("jane@a.com"), ConnId(1), &update)
        .unwrap();
    run.take(done.effects);
    run.updated(&call.id, done.participant);

    let m = actor("mod@a.com");
    let flags = ServerFlags {
        server_muted: Some(true),
        server_deafened: None,
    };
    let done = run
        .calls
        .set_server_flags(&g, &voice, &actor("bob@b.com"), flags, &m);
    run.take(done.unwrap().effects);

    let mv = MoveRequest {
        group_id: g.clone(),
        channel_id: voice.clone(),
        target: actor("bob@b.com"),
        to_channel: lounge.clone(),
        to: MoveTarget::Allowed {
            call_limit: CallLimitAt::default(),
        },
        by: m.clone(),
    };
    let ids = run.ids();
    let moved = run.calls.move_participant(&mv, ids, t(3)).unwrap();
    run.take(moved.effects);

    let effects = run
        .calls
        .remove(&g, &voice, &actor("cat@a.com"), &m, t(4))
        .unwrap();
    run.take(effects);
    let grace = run.calls.disconnect(ConnId(1));
    let Some(Effect::ScheduleGrace {
        call: cid,
        session,
        generation,
        ..
    }) = grace.first()
    else {
        panic!("no grace timer")
    };
    let effects = run.calls.grace_expired(cid, session, *generation, t(19));
    run.take(effects);
    assert!(run.calls.call(&jane.call.id).is_none(), "voice ended empty");

    let dan = run.enter("dan@a.com", 4, "chn_lounge", 20);
    let effects = run.calls.access_lost(
        &actor("dan@a.com"),
        &CallScope::Channel {
            group_id: g.clone(),
            channel_id: lounge.clone(),
        },
        &dan.session,
        t(21),
    );
    run.take(effects);
    let effects = run.calls.end_call(&g, &lounge, &m, t(30)).unwrap();
    run.take(effects);
    run.enter("eve@a.com", 5, "chn_voice", 40);
    let effects = run.calls.channel_deleted(&g, &voice, t(41));
    run.take(effects);

    let seen = run.validate();
    for kind in [
        "call.started",
        "call.participant",
        "call.ended",
        "call.joined",
        "call.updated",
        "call.moved",
    ] {
        assert!(
            seen.iter().any(|s| s == kind),
            "{kind} never emitted: {seen:?}"
        );
    }
}

#[test]
fn a_direct_calls_snapshots_and_events_match_the_schemas() {
    let mut run = Run::new();
    let call_schema = schema("call.json");

    let rung = run.direct("jane@a.com", 1, Some("bob@b.com"), 0);
    assert_valid(&call_schema, &serde_json::to_value(&rung.call).unwrap());
    let answered = run.direct("bob@b.com", 2, None, 5);
    assert_valid(&call_schema, &serde_json::to_value(&answered.call).unwrap());
    let effects = run
        .calls
        .leave(&actor("jane@a.com"), ConnId(1), &rung.call.id, t(65))
        .unwrap();
    run.take(effects);

    // Declined, missed and cancelled rings.
    let second = run.direct("jane@a.com", 1, Some("bob@b.com"), 100);
    let effects = run
        .calls
        .decline(&actor("bob@b.com"), &second.call.id, t(101))
        .unwrap();
    run.take(effects);
    let third = run.direct("jane@a.com", 1, Some("bob@b.com"), 200);
    let generation = run.ring_generation.unwrap();
    let effects = run.calls.ring_expired(&third.call.id, generation, t(245));
    run.take(effects);
    let fourth = run.direct("jane@a.com", 1, Some("bob@b.com"), 300);
    let effects = run
        .calls
        .leave(&actor("jane@a.com"), ConnId(1), &fourth.call.id, t(310))
        .unwrap();
    run.take(effects);

    let seen = run.validate();
    for kind in [
        "call.started",
        "call.ring",
        "call.participant",
        "call.ended",
        "call.joined",
    ] {
        assert!(
            seen.iter().any(|s| s == kind),
            "{kind} never emitted: {seen:?}"
        );
    }
    let ended: Vec<&str> = run
        .emitted
        .iter()
        .filter(|f| f["type"] == "call.ended")
        .map(|f| f["data"]["reason"].as_str().unwrap())
        .collect();
    assert_eq!(ended, ["left", "declined", "missed", "cancelled"]);
}
