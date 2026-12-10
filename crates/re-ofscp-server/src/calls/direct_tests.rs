//! Direct calls (§9.7): ringing, answering, declining, the ring timeout,
//! cancelling, and the end of an active direct call.

use ofscp_core::wire::{CallRole, CallScope, CallState, CallTopology, TopologyCaps};
use ofscp_core::ws::Event;

use super::test_support::*;
use super::{
    Admission, Audience, CallError, Calls, DEFAULT_GRACE, Effect, JoinKind, JoinRequest, Policy,
    RingCheck, RingOutcome,
};

const CALLER: &str = "jane@a.com";
const CALLEE: &str = "bob@b.com";

/// Jane rings Bob; returns the join and the ring timer's generation.
fn ring(h: &mut Harness) -> (super::Joined, u64) {
    let joined = h
        .join(
            direct_req(CALLER, 1, dm(CALLER, CALLEE), Some(CALLEE)),
            t(0),
        )
        .unwrap();
    let generation = joined
        .effects
        .iter()
        .find_map(|e| match e {
            Effect::ScheduleRing { generation, .. } => Some(*generation),
            _ => None,
        })
        .unwrap();
    (joined, generation)
}

/// Bob answers on connection `c`.
fn answer(h: &mut Harness, c: u64, now: i64) -> super::Joined {
    h.join(direct_req(CALLEE, c, dm(CALLER, CALLEE), None), t(now))
        .unwrap()
}

fn both() -> Audience {
    Audience::Actors(vec![actor(CALLER), actor(CALLEE)])
}

#[test]
fn a_join_on_a_conversation_without_a_call_rings_the_callee() {
    let mut h = Harness::new();
    let mut req = direct_req(CALLER, 1, dm(CALLER, CALLEE), Some(CALLEE));
    req.flags.video = Some(true);
    let joined = h.join(req, t(0)).unwrap();
    assert_eq!(
        describe(&joined.effects),
        ["started", "ring", "ring-started", "ring-timer"]
    );
    assert_eq!(*audience(&joined.effects, 0), both());
    assert_eq!(
        *audience(&joined.effects, 1),
        Audience::Actors(vec![actor(CALLEE)])
    );
    let call = &joined.call;
    assert_eq!(call.state, CallState::Ringing);
    assert_eq!(
        call.topology,
        CallTopology::Mesh,
        "direct calls prefer mesh"
    );
    assert_eq!(call.video, Some(true));
    assert_eq!(
        call.participants.len(),
        1,
        "a ringing call lists only the caller"
    );
    assert_eq!(call.participants[0].role, CallRole::Caller);
    assert_eq!(
        h.calls.rings_for(&actor(CALLEE)),
        std::slice::from_ref(call)
    );
    assert!(h.calls.rings_for(&actor(CALLER)).is_empty());
}

#[test]
fn a_failed_ring_check_is_not_found_and_changes_nothing() {
    let mut h = Harness::new();
    let before = h.fingerprint();
    let cases = [
        direct_req(CALLER, 1, dm(CALLER, CALLEE), None),
        direct_req(CALLER, 1, dm(CALLER, CALLEE), Some(CALLER)),
        direct_req(CALLER, 1, dm(CALLER, "cat@b.com"), Some(CALLEE)),
        direct_req(CALLER, 1, dm(CALLER, CALLEE), Some("bob@c.com")),
    ];
    for req in cases {
        assert_eq!(h.join(req, t(0)).unwrap_err(), CallError::NotFound);
        assert_eq!(h.fingerprint(), before);
    }
}

#[test]
fn a_refused_ring_is_answered_by_the_check_and_changes_nothing() {
    let mut h = Harness::new();
    let before = h.fingerprint();
    let with = |ring| JoinRequest {
        admission: Admission::Direct {
            dm_id: dm(CALLER, CALLEE),
            ring,
        },
        ..direct_req(CALLER, 1, dm(CALLER, CALLEE), None)
    };
    let cases = [
        (RingCheck::Refused, CallError::DmRefused),
        (RingCheck::Pending, CallError::DmRequestPending),
        (RingCheck::Unknown, CallError::NotFound),
        // A shell that skipped the check must not ring by default.
        (RingCheck::Unchecked, CallError::NotFound),
    ];
    for (ring, refusal) in cases {
        assert_eq!(h.join(with(ring), t(0)).unwrap_err(), refusal);
        assert_eq!(
            refusal.status(),
            if refusal == CallError::NotFound {
                404
            } else {
                403
            }
        );
        assert_eq!(h.fingerprint(), before);
    }
}

#[test]
fn the_ring_check_does_not_apply_to_a_conversation_with_a_call() {
    // §9.7: with a call under the `dmId`, its caller and callee join it
    // whatever a fresh ring check would say (a block after the ring does
    // not end it).
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    let answer = JoinRequest {
        admission: Admission::Direct {
            dm_id: dm(CALLER, CALLEE),
            ring: RingCheck::Refused,
        },
        ..direct_req(CALLEE, 2, dm(CALLER, CALLEE), None)
    };
    let joined = h.join(answer, t(1)).unwrap();
    assert_eq!(joined.call.id, rung.call.id);
}

#[test]
fn a_host_without_direct_calls_answers_not_found() {
    let policy = Policy::new(Some(mesh()), None, None, DEFAULT_GRACE).unwrap();
    let mut h = Harness::with(Calls::new(policy));
    let req = direct_req(CALLER, 1, dm(CALLER, CALLEE), Some(CALLEE));
    assert_eq!(h.join(req, t(0)).unwrap_err(), CallError::NotFound);
}

#[test]
fn a_direct_call_falls_back_to_sfu() {
    let sfu = TopologyCaps {
        max_participants: 25,
        max_video_tracks: 16,
    };
    let policy = Policy::new(
        None,
        Some(sfu),
        std::num::NonZeroU32::new(30),
        DEFAULT_GRACE,
    );
    let mut h = Harness::with(Calls::new(policy.unwrap()));
    let req = direct_req(CALLER, 1, dm(CALLER, CALLEE), Some(CALLEE));
    let ids = h.ids.next();
    let joined = h
        .calls
        .join(req, ids, t(0), |plan| {
            assert_eq!(
                plan.kind,
                JoinKind::Ring {
                    callee: actor(CALLEE)
                }
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(joined.call.topology, CallTopology::Sfu);
}

#[test]
fn the_callee_answers_and_the_call_becomes_active() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    let answered = answer(&mut h, 7, 4);
    assert_eq!(answered.call.id, rung.call.id);
    assert_eq!(answered.call.state, CallState::Active);
    assert_eq!(
        describe(&answered.effects),
        ["joined bob@b.com", "ring-ended answered"]
    );
    assert_eq!(*audience(&answered.effects, 0), both());
    let roles: Vec<_> = answered
        .call
        .participants
        .iter()
        .map(|p| p.role.clone())
        .collect();
    assert_eq!(roles, [CallRole::Caller, CallRole::Callee]);
    assert!(h.calls.rings_for(&actor(CALLEE)).is_empty());
}

#[test]
fn only_the_caller_and_callee_reach_an_existing_direct_call() {
    let mut h = Harness::new();
    ring(&mut h);
    let before = h.fingerprint();
    // A stranger, even one the ring check would accept for itself.
    let stranger = direct_req("cat@a.com", 3, dm(CALLER, CALLEE), Some(CALLEE));
    assert_eq!(h.join(stranger, t(1)).unwrap_err(), CallError::NotFound);
    // Bob's namesake on another provider.
    let namesake = direct_req("bob@c.com", 3, dm(CALLER, CALLEE), None);
    assert_eq!(h.join(namesake, t(1)).unwrap_err(), CallError::NotFound);
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn decline_ends_the_ring_declined_by_the_callee() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    let id = &rung.call.id;
    let before = h.fingerprint();
    // Only the callee of a ringing call may decline.
    for who in [CALLER, "cat@a.com", "bob@c.com"] {
        assert_eq!(
            h.calls.decline(&actor(who), id, t(1)).unwrap_err(),
            CallError::NotFound
        );
    }
    assert_eq!(h.fingerprint(), before);
    let effects = h.calls.decline(&actor(CALLEE), id, t(2)).unwrap();
    assert_eq!(
        describe(&effects),
        [
            "left jane@a.com ended",
            "ended declined",
            "ring-ended declined"
        ]
    );
    let Event::CallEnded(ended) = events(&effects)[1] else {
        panic!()
    };
    assert_eq!(ended.ended_by, Some(actor(CALLEE)));
    assert_eq!(ended.duration, None, "never active");
    assert_eq!(*audience(&effects, 1), both());
    assert!(h.calls.participation(&actor(CALLER)).is_none());
}

#[test]
fn an_answered_call_cannot_be_declined() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    answer(&mut h, 2, 1);
    let err = h.calls.decline(&actor(CALLEE), &rung.call.id, t(2));
    assert_eq!(err.unwrap_err(), CallError::NotFound);
}

#[test]
fn an_unanswered_ring_ends_missed() {
    let mut h = Harness::new();
    let (rung, generation) = ring(&mut h);
    let id = &rung.call.id;
    // A timer of another generation is stale.
    let before = h.fingerprint();
    assert!(h.calls.ring_expired(id, generation + 1, t(45)).is_empty());
    assert_eq!(h.fingerprint(), before);
    let effects = h.calls.ring_expired(id, generation, t(45));
    assert_eq!(
        describe(&effects),
        ["left jane@a.com ended", "ended missed", "ring-ended missed"]
    );
    let Some(Effect::RingEnded {
        outcome,
        dm_id,
        caller,
        callee,
        ..
    }) = effects.last()
    else {
        panic!()
    };
    assert!(outcome.is_missed_call());
    assert_eq!(
        (dm_id, caller, callee),
        (&dm(CALLER, CALLEE), &actor(CALLER), &actor(CALLEE))
    );
}

#[test]
fn a_ring_timer_after_an_answer_is_stale() {
    let mut h = Harness::new();
    let (rung, generation) = ring(&mut h);
    answer(&mut h, 2, 3);
    let before = h.fingerprint();
    assert!(
        h.calls
            .ring_expired(&rung.call.id, generation, t(45))
            .is_empty()
    );
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn the_caller_leaving_a_ring_cancels_it() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    let effects = h
        .calls
        .leave(&actor(CALLER), conn(1), &rung.call.id, t(5))
        .unwrap();
    assert_eq!(
        describe(&effects),
        [
            "left jane@a.com left",
            "ended cancelled",
            "ring-ended cancelled"
        ]
    );
    let Some(Effect::RingEnded { outcome, .. }) = effects.last() else {
        panic!()
    };
    assert_eq!(*outcome, RingOutcome::Cancelled);
    assert!(outcome.is_missed_call());
}

#[test]
fn a_caller_whose_connection_drops_cancels_when_the_grace_runs_out() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    let grace = h.calls.disconnect(conn(1));
    let Effect::ScheduleGrace {
        session,
        generation,
        ..
    } = &grace[0]
    else {
        panic!()
    };
    let effects = h
        .calls
        .grace_expired(&rung.call.id, session, *generation, t(15));
    assert_eq!(
        describe(&effects),
        [
            "left jane@a.com disconnected",
            "ended cancelled",
            "ring-ended cancelled"
        ]
    );
}

#[test]
fn a_caller_switching_to_another_call_cancels_the_ring() {
    let mut h = Harness::new();
    ring(&mut h);
    let joined = h.enter(CALLER, 1, VOICE, t(2));
    assert_eq!(
        describe(&joined.effects),
        [
            "left jane@a.com switched",
            "ended cancelled",
            "ring-ended cancelled",
            "started",
            "covered ConnId(1)"
        ]
    );
}

#[test]
fn a_caller_rejoining_from_another_device_keeps_it_ringing() {
    let mut h = Harness::new();
    let (rung, generation) = ring(&mut h);
    let swapped = h
        .join(direct_req(CALLER, 2, dm(CALLER, CALLEE), None), t(3))
        .unwrap();
    assert_eq!(
        describe(&swapped.effects),
        ["left jane@a.com switched", "joined jane@a.com"]
    );
    assert_eq!(swapped.call.state, CallState::Ringing);
    assert_eq!(swapped.call.participants[0].role, CallRole::Caller);
    // The original ring timer still applies.
    let effects = h.calls.ring_expired(&rung.call.id, generation, t(45));
    assert_eq!(describe(&effects)[1], "ended missed");
}

#[test]
fn either_party_leaving_an_active_call_ends_it_left() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    answer(&mut h, 2, 10);
    let effects = h
        .calls
        .leave(&actor(CALLEE), conn(2), &rung.call.id, t(70))
        .unwrap();
    assert_eq!(
        describe(&effects),
        ["left bob@b.com left", "left jane@a.com ended", "ended left"]
    );
    let Event::CallEnded(ended) = events(&effects)[2] else {
        panic!()
    };
    assert_eq!(ended.ended_by, Some(actor(CALLEE)));
    assert_eq!(ended.duration, Some(60), "seconds active, from the answer");
    assert!(
        h.calls
            .call_for(&CallScope::Direct {
                dm_id: dm(CALLER, CALLEE),
            })
            .is_none()
    );
    // The conversation's next call gets a new id.
    let (next, _) = ring(&mut h);
    assert_ne!(next.call.id, rung.call.id);
}

#[test]
fn a_party_rejoining_an_active_call_swaps_without_ending_it() {
    let mut h = Harness::new();
    let (rung, _) = ring(&mut h);
    answer(&mut h, 2, 1);
    let again = answer(&mut h, 3, 2);
    assert_eq!(
        describe(&again.effects),
        ["left bob@b.com switched", "joined bob@b.com"]
    );
    assert_eq!(again.call.id, rung.call.id);
    assert_eq!(again.call.participants[1].role, CallRole::Callee);
}
