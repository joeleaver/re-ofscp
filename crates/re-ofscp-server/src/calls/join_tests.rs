//! `call.join` on channel calls (§9.3, §9.6): the refusal order, the
//! counts, one call per actor, the swap and resume.

use ofscp_core::wire::{CallRole, CallState, CallTopology};
use ofscp_core::ws::Event;

use super::test_support::*;
use super::{CallError, ChannelAccess, JoinFlags, JoinKind};

/// Every refusal of a join, and that it changes nothing.
fn refused(h: &mut Harness, req: super::JoinRequest, want: CallError) {
    let before = h.fingerprint();
    assert_eq!(h.join(req, t(50)).unwrap_err(), want);
    assert_eq!(
        h.fingerprint(),
        before,
        "a refused join changed the machine"
    );
}

#[test]
fn the_first_join_starts_the_call_with_the_joiner() {
    let mut h = Harness::new();
    let joined = h.enter("jane@a.com", 1, VOICE, t(0));
    assert_eq!(
        describe(&joined.effects),
        ["started", "covered ConnId(1)"],
        "the joiner's snapshot covers the queued events"
    );
    let call = &joined.call;
    assert_eq!(call.state, CallState::Active);
    assert_eq!(call.topology, CallTopology::Mesh);
    assert_eq!(call.started_by, actor("jane@a.com"));
    assert_eq!(call.started_at, t(0));
    assert_eq!(call.participants.len(), 1);
    assert_eq!(call.participants[0].session, joined.session);
    assert_eq!(call.participants[0].role, CallRole::Participant);
    assert_eq!(conns(audience(&joined.effects, 0)), [1]);
    let Event::CallStarted(started) = events(&joined.effects)[0] else {
        panic!("not call.started");
    };
    assert_eq!(&started.call, call);
}

#[test]
fn a_second_join_enters_and_announces_to_everyone() {
    let mut h = Harness::new();
    let first = h.enter("jane@a.com", 1, VOICE, t(0));
    let second = h.enter("bob@b.com", 2, VOICE, t(5));
    assert_eq!(second.call.id, first.call.id);
    assert_eq!(
        describe(&second.effects),
        ["joined bob@b.com", "covered ConnId(2)"]
    );
    assert_eq!(conns(audience(&second.effects, 0)), [1, 2]);
    let users: Vec<_> = second
        .call
        .participants
        .iter()
        .map(|p| p.user.to_string())
        .collect();
    assert_eq!(users, ["jane@a.com", "bob@b.com"], "joinedAt order");
    assert_ne!(second.session, first.session);
}

#[test]
fn the_refusals_come_in_the_spec_order_and_change_nothing() {
    let mut h = Harness::with(machine_with(caps(2, 4)));
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));

    // Step 1 beats every later step: deafened without muted.
    let mut req = channel_req("eve@a.com", 3, VOICE, ChannelAccess::Unreadable);
    req.flags = JoinFlags {
        deafened: true,
        ..JoinFlags::default()
    };
    refused(&mut h, req, CallError::BadRequest);
    // Step 2: unreadable, then not a call channel.
    let unreadable = channel_req("eve@a.com", 3, VOICE, ChannelAccess::Unreadable);
    refused(&mut h, unreadable, CallError::NotFound);
    let text = channel_req("eve@a.com", 3, VOICE, ChannelAccess::NotCallChannel);
    refused(&mut h, text, CallError::BadRequest);
    // Step 3.
    let no_join = channel_req("eve@a.com", 3, VOICE, ChannelAccess::NoJoin);
    refused(&mut h, no_join, CallError::Forbidden);
    // Step 4.
    let full = channel_req("eve@a.com", 3, VOICE, allowed(None, false));
    refused(&mut h, full, CallError::CallFull);
}

#[test]
fn the_last_check_runs_after_the_machine_and_its_refusal_changes_nothing() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    let before = h.fingerprint();
    let mut seen = None;
    let req = channel_req("bob@a.com", 2, VOICE, allowed(None, false));
    let err = h
        .calls
        .join(req, h.ids.next(), t(1), |plan| {
            seen = Some(plan.clone());
            Err(CallError::TooManyRequests {
                retry_after_secs: 3,
            })
        })
        .unwrap_err();
    assert_eq!(err.code(), "too_many_requests");
    assert_eq!(h.fingerprint(), before);
    let plan = seen.unwrap();
    assert_eq!(plan.kind, JoinKind::Enter);
    assert_eq!(plan.topology, CallTopology::Mesh);
    assert!(plan.call.is_some(), "it enters a call");

    // A machine refusal never reaches the last check.
    let unreadable = channel_req("bob@a.com", 2, VOICE, ChannelAccess::Unreadable);
    let err = h
        .calls
        .join(unreadable, h.ids.next(), t(1), |_| panic!("called"))
        .unwrap_err();
    assert_eq!(err, CallError::NotFound);
}

#[test]
fn the_plan_names_each_kind_of_join() {
    let mut h = Harness::new();
    let mut kinds = Vec::new();
    let mut join = |h: &mut Harness, req: super::JoinRequest| {
        let ids = h.ids.next();
        h.calls
            .join(req, ids, t(0), |p| {
                kinds.push(p.kind.clone());
                Ok(())
            })
            .unwrap()
    };
    let first = join(
        &mut h,
        channel_req("jane@a.com", 1, VOICE, allowed(None, false)),
    );
    join(
        &mut h,
        channel_req("bob@a.com", 2, VOICE, allowed(None, false)),
    );
    join(
        &mut h,
        channel_req("bob@a.com", 3, VOICE, allowed(None, false)),
    );
    let mut resume = channel_req("jane@a.com", 4, VOICE, allowed(None, false));
    resume.resume = Some(first.session);
    join(&mut h, resume);
    assert_eq!(
        kinds,
        [
            JoinKind::Start,
            JoinKind::Enter,
            JoinKind::Swap,
            JoinKind::Resume
        ]
    );
}

#[test]
fn call_full_leaves_out_the_joiners_own_participation() {
    let mut h = Harness::with(machine_with(caps(2, 4)));
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    // Jane on another device: the call is full, but not for her.
    let swapped = h.enter("jane@a.com", 3, VOICE, t(2));
    assert_eq!(
        describe(&swapped.effects),
        [
            "left jane@a.com switched",
            "joined jane@a.com",
            "covered ConnId(3)"
        ]
    );
    assert_eq!(swapped.call.participants.len(), 2);
    // Also while suspended.
    h.calls.disconnect(conn(3));
    let again = h.enter("jane@a.com", 4, VOICE, t(3));
    assert_eq!(again.call.participants.len(), 2);
    assert_ne!(again.session, jane.session);
}

#[test]
fn a_resume_naming_another_actors_session_does_not_count_as_own() {
    let mut h = Harness::with(machine_with(caps(2, 4)));
    h.enter("jane@a.com", 1, VOICE, t(0));
    let bob = h.enter("bob@a.com", 2, VOICE, t(1));
    let mut req = channel_req("eve@a.com", 3, VOICE, allowed(None, false));
    req.resume = Some(bob.session);
    refused(&mut h, req, CallError::CallFull);
}

#[test]
fn call_limit_binds_all_but_call_move_holders() {
    let mut h = Harness::new();
    let limited = || allowed(Some(2), false);
    h.join(channel_req("jane@a.com", 1, VOICE, limited()), t(0))
        .unwrap();
    let bob = h
        .join(channel_req("bob@a.com", 2, VOICE, limited()), t(1))
        .unwrap();
    assert_eq!(
        bob.call.limits.max_participants, 2,
        "limits report callLimit"
    );
    refused(
        &mut h,
        channel_req("eve@a.com", 3, VOICE, limited()),
        CallError::CallFull,
    );
    // `call:move` exceeds callLimit, up to the topology's cap.
    let mover = h
        .join(
            channel_req("mod@a.com", 4, VOICE, allowed(Some(2), true)),
            t(2),
        )
        .unwrap();
    assert_eq!(mover.call.participants.len(), 3);
}

#[test]
fn nobody_exceeds_the_topology_cap() {
    let mut h = Harness::with(machine_with(caps(2, 4)));
    h.join(
        channel_req("jane@a.com", 1, VOICE, allowed(Some(5), true)),
        t(0),
    )
    .unwrap();
    h.join(
        channel_req("bob@a.com", 2, VOICE, allowed(Some(5), true)),
        t(1),
    )
    .unwrap();
    let req = channel_req("mod@a.com", 3, VOICE, allowed(Some(5), true));
    refused(&mut h, req, CallError::CallFull);
}

#[test]
fn lowering_call_limit_removes_no_one_and_never_refuses_a_rejoin() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    h.enter("cat@a.com", 3, VOICE, t(2));
    h.calls
        .set_call_limit(&id(GROUP), &id(VOICE), limit_at(Some(1), 1));
    let call = h.calls.call_for(&scope(VOICE)).unwrap();
    assert_eq!(call.participants.len(), 3);
    assert_eq!(call.limits.max_participants, 1);
    let rejoin = h.join(
        channel_req("bob@a.com", 4, VOICE, allowed(Some(1), false)),
        t(3),
    );
    assert_eq!(rejoin.unwrap().call.participants.len(), 3);
    let newcomer = channel_req("eve@a.com", 5, VOICE, allowed(Some(1), false));
    refused(&mut h, newcomer, CallError::CallFull);
}

/// A join that read the channel before a `PATCH` changed `callLimit`, and
/// reached the machine after the change was reported, neither writes the
/// old limit back nor is admitted by it (§9.6).
#[test]
fn a_join_that_read_an_older_revision_keeps_the_newer_limit() {
    let mut h = Harness::new();
    h.join(
        channel_req("jane@a.com", 1, VOICE, allowed_at(Some(5), false, 1)),
        t(0),
    )
    .unwrap();
    h.calls
        .set_call_limit(&id(GROUP), &id(VOICE), limit_at(Some(1), 2));
    // Bob's read (revision 1, limit 5) would admit him; the newer one does
    // not, and the refusal leaves the call as it was.
    let stale = channel_req("bob@a.com", 2, VOICE, allowed_at(Some(5), false, 1));
    refused(&mut h, stale, CallError::CallFull);
    // Moving the limit up in revision 3, then a join that read revision 1,
    // still reports revision 3's limit.
    h.calls
        .set_call_limit(&id(GROUP), &id(VOICE), limit_at(Some(4), 3));
    let bob = h
        .join(
            channel_req("bob@a.com", 2, VOICE, allowed_at(Some(5), false, 1)),
            t(1),
        )
        .unwrap();
    assert_eq!(bob.call.limits.max_participants, 4);
    // A late report of an older write changes nothing either.
    h.calls
        .set_call_limit(&id(GROUP), &id(VOICE), limit_at(Some(7), 2));
    let call = h.calls.call_for(&scope(VOICE)).unwrap();
    assert_eq!(call.limits.max_participants, 4);
}

#[test]
fn joining_another_call_ends_the_old_participation_switched() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let lounge = h.enter("jane@a.com", 1, LOUNGE, t(2));
    assert_eq!(
        describe(&lounge.effects),
        ["left jane@a.com switched", "started", "covered ConnId(1)"]
    );
    // The old call goes on without her.
    let voice = h.calls.call_for(&scope(VOICE)).unwrap();
    assert_eq!(voice.participants.len(), 1);
    // Bob switching ends the now-empty voice call.
    let bob = h.enter("bob@a.com", 2, LOUNGE, t(3));
    assert_eq!(
        describe(&bob.effects),
        [
            "left bob@a.com switched",
            "ended empty",
            "joined bob@a.com",
            "covered ConnId(2)"
        ]
    );
    assert!(h.calls.call_for(&scope(VOICE)).is_none());
    assert_eq!(
        h.calls.participation(&actor("bob@a.com")).unwrap().0,
        lounge.call.id
    );
}

#[test]
fn the_same_call_swaps_in_place_keeping_role_and_audio_flags() {
    let mut h = Harness::new();
    let mut req = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    req.flags = JoinFlags {
        muted: true,
        deafened: true,
        camera: true,
        video: None,
    };
    let old = h.join(req, t(0)).unwrap();
    h.enter("bob@a.com", 2, VOICE, t(1));
    // A swap asking for no camera and unmuted keeps the audio flags.
    let new = h.enter("jane@a.com", 3, VOICE, t(9));
    assert_eq!(
        describe(&new.effects),
        [
            "left jane@a.com switched",
            "joined jane@a.com",
            "covered ConnId(3)"
        ]
    );
    // The old connection hears its own `left`.
    assert_eq!(conns(audience(&new.effects, 0)), [1, 2]);
    assert_eq!(conns(audience(&new.effects, 1)), [2, 3]);
    let me = new
        .call
        .participants
        .iter()
        .find(|p| p.session == new.session)
        .unwrap();
    assert!(me.muted && me.deafened && !me.camera && !me.screen);
    assert_eq!(me.joined_at, t(9));
    assert_eq!(me.role, CallRole::Participant);
    assert!(
        new.call
            .participants
            .iter()
            .all(|p| p.session != old.session)
    );
    assert_eq!(new.call.id, old.call.id, "the call does not end");
}

#[test]
fn a_swap_counts_the_camera_without_the_old_sessions_flags() {
    let mut h = Harness::with(machine_with(caps(8, 1)));
    let mut req = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    req.flags.camera = true;
    assert!(h.join(req.clone(), t(0)).unwrap().call.participants[0].camera);
    req.conn = conn(2);
    let swapped = h.join(req, t(1)).unwrap();
    assert!(swapped.call.participants[0].camera);
}

#[test]
fn a_camera_past_the_video_cap_is_admitted_off() {
    let mut h = Harness::with(machine_with(caps(8, 1)));
    let mut jane = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    jane.flags.camera = true;
    h.join(jane, t(0)).unwrap();
    let mut bob = channel_req("bob@a.com", 2, VOICE, allowed(None, false));
    bob.flags.camera = true;
    let joined = h.join(bob, t(1)).unwrap();
    let bob = &joined.call.participants[1];
    assert!(!bob.camera, "admitted with camera false");
}

#[test]
fn resume_rebinds_the_actors_own_suspended_session() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let grace = h.calls.disconnect(conn(1));
    assert_eq!(describe(&grace), [format!("grace {}", jane.session)]);
    let mut req = channel_req("jane@a.com", 7, VOICE, allowed(None, false));
    req.resume = Some(jane.session.clone());
    let resumed = h.join(req, t(5)).unwrap();
    assert_eq!(resumed.session, jane.session);
    assert_eq!(
        describe(&resumed.effects),
        ["updated jane@a.com", "covered ConnId(7)"]
    );
    let me = &resumed.call.participants[0];
    assert_eq!(me.joined_at, t(0), "joinedAt kept");
    assert_eq!(conns(audience(&resumed.effects, 0)), [2, 7]);
    let Some(Event::CallParticipant(e)) = events(&resumed.effects).first().copied() else {
        panic!("{:?}", describe(&resumed.effects))
    };
    assert!(e.resumed, "the resume's `updated` says so (ofscp#74)");
    // The old grace timer is stale now.
    let super::Effect::ScheduleGrace {
        call,
        session,
        generation,
        ..
    } = &grace[0]
    else {
        panic!()
    };
    let before = h.fingerprint();
    assert!(
        h.calls
            .grace_expired(call, session, *generation, t(20))
            .is_empty()
    );
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn resume_also_takes_over_a_session_still_bound_elsewhere() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let mut req = channel_req("jane@a.com", 2, VOICE, allowed(None, false));
    req.resume = Some(jane.session.clone());
    let resumed = h.join(req, t(1)).unwrap();
    assert_eq!(resumed.session, jane.session);
    // Connection 1 is no longer the participant's.
    let leave = h
        .calls
        .leave(&actor("jane@a.com"), conn(1), &jane.call.id, t(2));
    assert_eq!(leave.unwrap_err(), CallError::NotFound);
}

#[test]
fn any_other_resume_is_ignored_and_the_join_proceeds_as_new() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let bob = h.enter("bob@a.com", 2, VOICE, t(1));
    // Another actor's session: Jane swaps instead of taking Bob's.
    let mut req = channel_req("jane@a.com", 3, VOICE, allowed(None, false));
    req.resume = Some(bob.session.clone());
    let joined = h.join(req, t(2)).unwrap();
    assert_ne!(joined.session, bob.session);
    assert_ne!(joined.session, jane.session);
    assert_eq!(
        describe(&joined.effects),
        [
            "left jane@a.com switched",
            "joined jane@a.com",
            "covered ConnId(3)"
        ]
    );
    // An ended session: a new participation.
    let mut req = channel_req("jane@a.com", 4, VOICE, allowed(None, false));
    req.resume = Some(jane.session.clone());
    let again = h.join(req, t(3)).unwrap();
    assert_ne!(again.session, jane.session);
    // A session of another call: proceeds as new, switching calls.
    let lounge = h.enter("cat@a.com", 5, LOUNGE, t(4));
    let mut req = channel_req("cat@a.com", 6, VOICE, allowed(None, false));
    req.resume = Some(lounge.session);
    let moved = h.join(req, t(5)).unwrap();
    assert_eq!(
        describe(&moved.effects),
        [
            "left cat@a.com switched",
            "ended empty",
            "joined cat@a.com",
            "covered ConnId(6)"
        ]
    );
}

#[test]
fn a_remote_actor_is_never_its_local_namesake() {
    let mut h = Harness::with(machine_with(caps(2, 4)));
    let local = h.enter("alice@a.com", 1, VOICE, t(0));
    let remote = h.enter("alice@b.com", 2, VOICE, t(1));
    assert_eq!(
        describe(&remote.effects),
        ["joined alice@b.com", "covered ConnId(2)"],
        "no swap"
    );
    assert_eq!(remote.call.participants.len(), 2);
    // A third alice is refused as full: neither participation is hers.
    let other = channel_req("alice@c.com", 3, VOICE, allowed(None, false));
    refused(&mut h, other, CallError::CallFull);
    assert_eq!(
        h.calls.participation(&actor("alice@a.com")).unwrap().1,
        local.session
    );
}

#[test]
fn the_video_hint_is_read_only_when_a_join_starts_a_call() {
    let mut h = Harness::new();
    let mut req = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    req.flags.video = Some(true);
    assert_eq!(h.join(req, t(0)).unwrap().call.video, Some(true));
    let mut req = channel_req("bob@a.com", 2, VOICE, allowed(None, false));
    req.flags.video = Some(false);
    assert_eq!(h.join(req, t(1)).unwrap().call.video, Some(true));
}
