//! A participation's life after joining (§9.3, §9.4, §9.5): leave,
//! update, disconnect and grace, losing access, signal routing.

use ofscp_core::wire::{CallTopology, SignalPeer};
use ofscp_core::ws::{CallUpdate, Event};

use super::test_support::*;
use super::{CallError, Effect, Policy, SignalRoute};

fn update(call: &ofscp_core::LocalId) -> CallUpdate {
    CallUpdate {
        call: call.clone(),
        muted: None,
        deafened: None,
        camera: None,
        screen: None,
    }
}

/// The grace timer a disconnect scheduled.
fn grace(effects: &[Effect]) -> (ofscp_core::LocalId, ofscp_core::wire::SessionId, u64) {
    match &effects[0] {
        Effect::ScheduleGrace {
            call,
            session,
            generation,
            ..
        } => (call.clone(), session.clone(), *generation),
        other => panic!("not a grace timer: {other:?}"),
    }
}

#[test]
fn leave_ends_the_participation_left() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let effects = h
        .calls
        .leave(&actor("jane@a.com"), conn(1), &jane.call.id, t(2))
        .unwrap();
    assert_eq!(describe(&effects), ["left jane@a.com left"]);
    assert_eq!(
        conns(audience(&effects, 0)),
        [1, 2],
        "the leaver hears it too"
    );
    assert!(h.calls.participation(&actor("jane@a.com")).is_none());
}

#[test]
fn the_last_leave_ends_a_channel_call_empty_with_its_duration() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let effects = h
        .calls
        .leave(&actor("jane@a.com"), conn(1), &jane.call.id, t(75))
        .unwrap();
    assert_eq!(describe(&effects), ["left jane@a.com left", "ended empty"]);
    let Event::CallEnded(ended) = events(&effects)[1] else {
        panic!()
    };
    assert_eq!(ended.duration, Some(75));
    assert_eq!(ended.ended_by, None);
    assert_eq!(ended.ended_at, t(75));
    assert_eq!(
        h.calls.summary(&id(GROUP), &id(VOICE)).state.as_str(),
        "inactive"
    );
    // The channel's next call gets a new id.
    let next = h.enter("jane@a.com", 1, VOICE, t(80));
    assert_ne!(next.call.id, jane.call.id);
}

#[test]
fn leave_refuses_a_call_the_connection_is_not_in() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let before = h.fingerprint();
    let jane_actor = actor("jane@a.com");
    for (who, c, call) in [
        (&jane_actor, 2, &jane.call.id),
        (&actor("bob@a.com"), 1, &jane.call.id),
        (&jane_actor, 1, &id("call_nope")),
    ] {
        assert_eq!(
            h.calls.leave(who, conn(c), call, t(1)).unwrap_err(),
            CallError::NotFound
        );
    }
    // Nor once suspended: the participation has no connection.
    h.calls.disconnect(conn(1));
    let suspended = h.fingerprint();
    assert_ne!(suspended, before);
    let err = h.calls.leave(&jane_actor, conn(1), &jane.call.id, t(1));
    assert_eq!(err.unwrap_err(), CallError::NotFound);
    assert_eq!(h.fingerprint(), suspended);
}

#[test]
fn update_changes_own_flags_and_announces_only_a_change() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let me = actor("jane@a.com");
    let mut u = update(&jane.call.id);
    u.muted = Some(true);
    u.camera = Some(true);
    let done = h.calls.update(&me, conn(1), &u).unwrap();
    assert!(done.participant.muted && done.participant.camera);
    assert_eq!(describe(&done.effects), ["updated jane@a.com"]);
    // The same again: acknowledged, nothing emitted.
    let same = h.calls.update(&me, conn(1), &u).unwrap();
    assert!(same.effects.is_empty());
    assert_eq!(same.participant, done.participant);
    // Omitted fields are unchanged.
    let mut screen = update(&jane.call.id);
    screen.screen = Some(true);
    let p = h.calls.update(&me, conn(1), &screen).unwrap().participant;
    assert!(p.muted && p.camera && p.screen);
}

#[test]
fn deafened_without_muted_is_refused_and_changes_nothing() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let me = actor("jane@a.com");
    let mut deafen_only = update(&jane.call.id);
    deafen_only.deafened = Some(true);
    let before = h.fingerprint();
    assert_eq!(
        h.calls.update(&me, conn(1), &deafen_only).unwrap_err(),
        CallError::BadRequest
    );
    assert_eq!(h.fingerprint(), before);
    // Deafen and mute in one command.
    deafen_only.muted = Some(true);
    h.calls.update(&me, conn(1), &deafen_only).unwrap();
    // Unmuting alone while deafened is refused; both at once is fine.
    let mut unmute = update(&jane.call.id);
    unmute.muted = Some(false);
    let before = h.fingerprint();
    assert_eq!(
        h.calls.update(&me, conn(1), &unmute).unwrap_err(),
        CallError::BadRequest
    );
    assert_eq!(h.fingerprint(), before);
    unmute.deafened = Some(false);
    let p = h.calls.update(&me, conn(1), &unmute).unwrap().participant;
    assert!(!p.muted && !p.deafened);
}

#[test]
fn update_past_the_video_cap_is_video_limit_and_changes_nothing() {
    let mut h = Harness::with(machine_with(caps(8, 2)));
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let (jane_a, bob_a) = (actor("jane@a.com"), actor("bob@a.com"));
    let mut both = update(&jane.call.id);
    both.camera = Some(true);
    both.screen = Some(true);
    h.calls.update(&jane_a, conn(1), &both).unwrap();
    let mut cam = update(&jane.call.id);
    cam.camera = Some(true);
    cam.muted = Some(true);
    let before = h.fingerprint();
    assert_eq!(
        h.calls.update(&bob_a, conn(2), &cam).unwrap_err(),
        CallError::VideoLimit
    );
    assert_eq!(h.fingerprint(), before, "the mute did not apply either");
    // Turning a track off is never refused, and then Bob's camera fits.
    let mut off = update(&jane.call.id);
    off.screen = Some(false);
    h.calls.update(&jane_a, conn(1), &off).unwrap();
    assert!(
        h.calls
            .update(&bob_a, conn(2), &cam)
            .unwrap()
            .participant
            .camera
    );
}

#[test]
fn update_from_a_connection_not_in_the_call_is_not_found() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let mut u = update(&jane.call.id);
    u.muted = Some(true);
    let err = h
        .calls
        .update(&actor("jane@a.com"), conn(9), &u)
        .unwrap_err();
    assert_eq!(err, CallError::NotFound);
    let err = h
        .calls
        .update(&actor("bob@a.com"), conn(1), &u)
        .unwrap_err();
    assert_eq!(err, CallError::NotFound);
}

#[test]
fn a_disconnect_suspends_and_the_grace_ends_it_disconnected() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let effects = h.calls.disconnect(conn(1));
    assert_eq!(describe(&effects), [format!("grace {}", jane.session)]);
    // Still listed while suspended, and no longer an audience.
    let call = h.calls.call(&jane.call.id).unwrap();
    assert_eq!(call.participants.len(), 2);
    let (cid, session, generation) = grace(&effects);
    let ended = h.calls.grace_expired(&cid, &session, generation, t(16));
    assert_eq!(describe(&ended), ["left jane@a.com disconnected"]);
    assert_eq!(conns(audience(&ended, 0)), [2]);
    // A second firing is stale.
    assert!(
        h.calls
            .grace_expired(&cid, &session, generation, t(17))
            .is_empty()
    );
}

#[test]
fn a_disconnect_of_an_unbound_connection_does_nothing() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    let before = h.fingerprint();
    assert!(h.calls.disconnect(conn(5)).is_empty());
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn a_stale_grace_generation_is_ignored() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let first = grace(&h.calls.disconnect(conn(1)));
    // Resumed, then dropped again: the first timer is stale.
    let mut req = channel_req("jane@a.com", 2, VOICE, allowed(None, false));
    req.resume = Some(jane.session.clone());
    h.join(req, t(3)).unwrap();
    let second = grace(&h.calls.disconnect(conn(2)));
    assert_ne!(first.2, second.2);
    let before = h.fingerprint();
    assert!(
        h.calls
            .grace_expired(&first.0, &first.1, first.2, t(15))
            .is_empty()
    );
    assert_eq!(h.fingerprint(), before);
    let ended = h.calls.grace_expired(&second.0, &second.1, second.2, t(18));
    assert_eq!(
        describe(&ended),
        ["left jane@a.com disconnected", "ended empty"]
    );
}

#[test]
fn a_grace_for_a_replaced_session_is_ignored() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(0));
    let timer = grace(&h.calls.disconnect(conn(1)));
    // Rejoined without resume: a swap, new session.
    h.enter("jane@a.com", 3, VOICE, t(2));
    let before = h.fingerprint();
    assert!(
        h.calls
            .grace_expired(&timer.0, &timer.1, timer.2, t(15))
            .is_empty()
    );
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn losing_access_ends_the_participation_access() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let bob = h.enter("bob@b.com", 2, VOICE, t(1));
    let effects = h
        .calls
        .access_lost(&actor("bob@b.com"), &scope(VOICE), &bob.session, t(2));
    assert_eq!(describe(&effects), ["left bob@b.com access"]);
    let effects = h
        .calls
        .access_lost(&actor("jane@a.com"), &scope(VOICE), &jane.session, t(3));
    assert_eq!(
        describe(&effects),
        ["left jane@a.com access", "ended empty"]
    );
    // Nobody left to lose it.
    assert!(
        h.calls
            .access_lost(&actor("jane@a.com"), &scope(VOICE), &jane.session, t(4))
            .is_empty()
    );
}

#[test]
fn losing_access_elsewhere_or_as_a_namesake_does_nothing() {
    let mut h = Harness::new();
    let alice = h.enter("alice@a.com", 1, VOICE, t(0));
    let before = h.fingerprint();
    assert!(
        h.calls
            .access_lost(&actor("alice@b.com"), &scope(VOICE), &alice.session, t(1))
            .is_empty()
    );
    assert!(
        h.calls
            .access_lost(&actor("alice@a.com"), &scope(LOUNGE), &alice.session, t(1))
            .is_empty()
    );
    assert_eq!(h.fingerprint(), before);
    let ps = h.calls.channel_participants(&id(GROUP));
    assert_eq!(ps, [(id(VOICE), actor("alice@a.com"), alice.session)]);
}

/// The re-check's race (0028, *Access*): it reads the participants, then
/// awaits the database. If the actor left and joined again meanwhile, the
/// verdict it reaches is about the participation it read, not the new
/// one, whose join checked access afresh; the new one stays.
#[test]
fn losing_access_spares_a_participation_begun_since_the_read() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    let bob = h.enter("bob@b.com", 2, VOICE, t(1));
    let read = h.calls.channel_participants(&id(GROUP));
    let (_, _, read_session) = read
        .iter()
        .find(|(_, a, _)| *a == actor("bob@b.com"))
        .cloned()
        .unwrap();
    assert_eq!(read_session, bob.session);

    // While the check awaits: bob leaves and joins again.
    h.calls
        .leave(&actor("bob@b.com"), conn(2), &bob.call.id, t(2))
        .unwrap();
    let again = h.enter("bob@b.com", 2, VOICE, t(3));
    assert_ne!(again.session, read_session);

    let before = h.fingerprint();
    let effects = h
        .calls
        .access_lost(&actor("bob@b.com"), &scope(VOICE), &read_session, t(4));
    assert!(effects.is_empty(), "{:?}", describe(&effects));
    assert_eq!(h.fingerprint(), before);

    // A re-check that reads the new participation still ends it.
    let effects = h
        .calls
        .access_lost(&actor("bob@b.com"), &scope(VOICE), &again.session, t(5));
    assert_eq!(describe(&effects), ["left bob@b.com access"]);
}

#[test]
fn a_mesh_signal_goes_to_the_addressees_connection() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let bob = h.enter("bob@b.com", 2, VOICE, t(1));
    let jane_a = actor("jane@a.com");
    let to_bob = SignalPeer::Session(bob.session.clone());
    let route = h
        .calls
        .route_signal(&jane_a, conn(1), &jane.call.id, &to_bob)
        .unwrap();
    assert_eq!(
        route,
        SignalRoute::Peer {
            conn: conn(2),
            from: jane.session.clone(),
            from_user: jane_a.clone(),
        }
    );
    assert_eq!(
        h.calls.bound_session(&jane_a, conn(1), &jane.call.id),
        Some(jane.session.clone())
    );
    // Not to herself, not to "sfu" in mesh, not from another connection,
    // not to an unknown session.
    let to_self = SignalPeer::Session(jane.session.clone());
    let unknown = SignalPeer::Session(sid("cps_nope"));
    for (c, to) in [
        (1, &to_self),
        (1, &SignalPeer::Sfu),
        (9, &to_bob),
        (1, &unknown),
    ] {
        let err = h
            .calls
            .route_signal(&jane_a, conn(c), &jane.call.id, to)
            .unwrap_err();
        assert_eq!(err, CallError::NotFound);
    }
    // To a suspended participant: dropped.
    h.calls.disconnect(conn(2));
    let route = h
        .calls
        .route_signal(&jane_a, conn(1), &jane.call.id, &to_bob)
        .unwrap();
    assert_eq!(route, SignalRoute::Dropped);
    // From a suspended participant: not found.
    let to_jane = SignalPeer::Session(jane.session);
    let err = h
        .calls
        .route_signal(&actor("bob@b.com"), conn(2), &bob.call.id, &to_jane);
    assert_eq!(err.unwrap_err(), CallError::NotFound);
}

#[test]
fn an_sfu_signal_goes_only_to_the_forwarding_unit() {
    let policy = Policy::new(None, Some(caps(25, 16)), None, super::DEFAULT_GRACE).unwrap();
    let mut h = Harness::with(super::Calls::new(policy));
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let bob = h.enter("bob@a.com", 2, VOICE, t(1));
    assert_eq!(jane.call.topology, CallTopology::Sfu);
    let jane_a = actor("jane@a.com");
    let route = h
        .calls
        .route_signal(&jane_a, conn(1), &jane.call.id, &SignalPeer::Sfu);
    match route.unwrap() {
        SignalRoute::Sfu { from } => assert_eq!(from.session, jane.session),
        other => panic!("routed to {other:?}"),
    }
    let to_bob = SignalPeer::Session(bob.session.clone());
    let err = h
        .calls
        .route_signal(&jane_a, conn(1), &jane.call.id, &to_bob);
    assert_eq!(err.unwrap_err(), CallError::NotFound);
    // The host's own signals reach a participant's bound connection, and
    // none reach a suspended one (§9.4).
    let call = &jane.call.id;
    assert_eq!(h.calls.sfu_addressee(call, &bob.session), Some(conn(2)));
    h.calls.disconnect(conn(2));
    assert_eq!(h.calls.sfu_addressee(call, &bob.session), None);
    assert_eq!(h.calls.sfu_addressee(call, &jane.session), Some(conn(1)));
}

#[test]
fn the_host_signals_no_one_in_a_mesh_call() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    assert_eq!(jane.call.topology, CallTopology::Mesh);
    assert_eq!(h.calls.sfu_addressee(&jane.call.id, &jane.session), None);
}
