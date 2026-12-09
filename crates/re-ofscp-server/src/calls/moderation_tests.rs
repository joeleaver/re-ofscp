//! Channel-call moderation (§9.6) and a deleted `call` channel (§5.5).

use ofscp_core::ws::Event;

use super::test_support::*;
use super::{CallError, CallLimitAt, Effect, MoveRequest, MoveTarget, ServerFlags};

const MODERATOR: &str = "mod@a.com";

fn flags(muted: Option<bool>, deafened: Option<bool>) -> ServerFlags {
    ServerFlags {
        server_muted: muted,
        server_deafened: deafened,
    }
}

fn move_req(target: &str, to: MoveTarget) -> MoveRequest {
    MoveRequest {
        group_id: id(GROUP),
        channel_id: id(VOICE),
        target: actor(target),
        to_channel: id(LOUNGE),
        to,
        by: actor(MODERATOR),
    }
}

fn open() -> MoveTarget {
    MoveTarget::Allowed {
        call_limit: CallLimitAt::default(),
    }
}

/// The `by` of the participant event at `index`.
fn by(effects: &[Effect], index: usize) -> Option<String> {
    match events(effects)[index] {
        Event::CallParticipant(p) => p.by.as_ref().map(ToString::to_string),
        other => panic!("not call.participant: {other:?}"),
    }
}

#[test]
fn server_flags_set_and_lift_with_by() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    let (g, c, jane, m) = (id(GROUP), id(VOICE), actor("jane@a.com"), actor(MODERATOR));
    let done = h
        .calls
        .set_server_flags(&g, &c, &jane, flags(Some(true), None), &m)
        .unwrap();
    assert!(done.participant.server_muted && !done.participant.server_deafened);
    assert_eq!(describe(&done.effects), ["updated jane@a.com"]);
    assert_eq!(by(&done.effects, 0).as_deref(), Some(MODERATOR));
    // Deafening does not set the other flag; the shell treats it as both.
    let done = h
        .calls
        .set_server_flags(&g, &c, &jane, flags(None, Some(true)), &m)
        .unwrap();
    assert!(done.participant.server_muted && done.participant.server_deafened);
    let done = h
        .calls
        .set_server_flags(&g, &c, &jane, flags(Some(false), None), &m)
        .unwrap();
    assert!(!done.participant.server_muted && done.participant.server_deafened);
    // No change: nothing emitted.
    let same = h
        .calls
        .set_server_flags(&g, &c, &jane, flags(Some(false), None), &m)
        .unwrap();
    assert!(same.effects.is_empty());
}

#[test]
fn server_flags_last_for_the_participation_but_survive_a_swap() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let (g, c, me, m) = (id(GROUP), id(VOICE), actor("jane@a.com"), actor(MODERATOR));
    h.calls
        .set_server_flags(&g, &c, &me, flags(Some(true), Some(true)), &m)
        .unwrap();
    // A swap keeps them (§9.3).
    let swapped = h.enter("jane@a.com", 2, VOICE, t(1));
    let p = &swapped.call.participants[0];
    assert!(p.server_muted && p.server_deafened);
    // Leaving and rejoining starts with both false (§9.6).
    h.calls.leave(&me, conn(2), &jane.call.id, t(2)).unwrap();
    let fresh = h.enter("jane@a.com", 3, VOICE, t(3));
    let p = &fresh.call.participants[0];
    assert!(!p.server_muted && !p.server_deafened);
}

#[test]
fn a_participant_cannot_clear_its_server_flags_with_update() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let (g, c, me, m) = (id(GROUP), id(VOICE), actor("jane@a.com"), actor(MODERATOR));
    h.calls
        .set_server_flags(&g, &c, &me, flags(Some(true), Some(true)), &m)
        .unwrap();
    let u = ofscp_core::ws::CallUpdate {
        call: jane.call.id.clone(),
        muted: Some(false),
        deafened: Some(false),
        camera: None,
        screen: None,
    };
    let p = h.calls.update(&me, conn(1), &u).unwrap().participant;
    assert!(p.server_muted, "serverMuted survives call.update");
    assert!(p.server_deafened, "serverDeafened survives call.update");
}

#[test]
fn moderation_of_no_call_or_a_non_participant_is_not_found() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    let before = h.fingerprint();
    let (g, m, now) = (id(GROUP), actor(MODERATOR), t(1));
    let jane = actor("jane@a.com");
    let cases = [
        (id(LOUNGE), jane.clone()),
        (id(VOICE), actor("bob@a.com")),
        (id(VOICE), actor("jane@b.com")),
    ];
    for (channel, target) in &cases {
        let f = flags(Some(true), None);
        assert_eq!(
            h.calls
                .set_server_flags(&g, channel, target, f, &m)
                .unwrap_err(),
            CallError::NotFound
        );
        assert_eq!(
            h.calls.remove(&g, channel, target, &m, now).unwrap_err(),
            CallError::NotFound
        );
        let mut req = move_req("jane@a.com", open());
        req.channel_id = channel.clone();
        req.target = target.clone();
        req.to_channel = id("chn_other");
        let err = h
            .calls
            .move_participant(&req, h.ids.next(), now)
            .unwrap_err();
        assert_eq!(err, CallError::NotFound);
    }
    assert_eq!(
        h.calls.end_call(&g, &id(LOUNGE), &m, now).unwrap_err(),
        CallError::NotFound
    );
    assert!(h.calls.channel_deleted(&g, &id(LOUNGE), now).is_empty());
    assert_eq!(h.fingerprint(), before);
}

#[test]
fn remove_ends_the_participation_removed_and_is_not_a_ban() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let (g, c, m) = (id(GROUP), id(VOICE), actor(MODERATOR));
    let effects = h
        .calls
        .remove(&g, &c, &actor("bob@a.com"), &m, t(2))
        .unwrap();
    assert_eq!(describe(&effects), ["left bob@a.com removed"]);
    assert_eq!(by(&effects, 0).as_deref(), Some(MODERATOR));
    assert_eq!(
        conns(audience(&effects, 0)),
        [1, 2],
        "the removed connection hears it"
    );
    h.enter("bob@a.com", 2, VOICE, t(3));
    // Removing the last participant ends the call empty.
    h.calls
        .remove(&g, &c, &actor("bob@a.com"), &m, t(4))
        .unwrap();
    let effects = h
        .calls
        .remove(&g, &c, &actor("jane@a.com"), &m, t(5))
        .unwrap();
    assert_eq!(
        describe(&effects),
        ["left jane@a.com removed", "ended empty"]
    );
}

#[test]
fn a_suspended_participant_can_still_be_removed() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    h.calls.disconnect(conn(2));
    let (g, c, m) = (id(GROUP), id(VOICE), actor(MODERATOR));
    let effects = h
        .calls
        .remove(&g, &c, &actor("bob@a.com"), &m, t(2))
        .unwrap();
    assert_eq!(
        conns(audience(&effects, 0)),
        [1],
        "no connection for the suspended"
    );
}

#[test]
fn move_starts_or_joins_the_target_call_on_the_same_connection() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let moved = h
        .calls
        .move_participant(&move_req("jane@a.com", open()), h.ids.next(), t(2))
        .unwrap();
    assert_eq!(
        describe(&moved.effects),
        [
            "left jane@a.com moved",
            "started",
            "covered ConnId(1)",
            "moved"
        ]
    );
    let Event::CallParticipant(left) = events(&moved.effects)[0] else {
        panic!()
    };
    assert_eq!(left.moved_to, Some(id(LOUNGE)));
    assert_eq!(left.by, Some(actor(MODERATOR)));
    let Effect::Moved {
        conn: c,
        call,
        session,
    } = &moved.effects[3]
    else {
        panic!()
    };
    assert_eq!(*c, conn(1));
    assert_ne!(*session, jane.session);
    assert_eq!(moved.participant.session, *session);
    assert_eq!(call.participants, std::slice::from_ref(&moved.participant));
    assert_eq!(call.started_by, actor("jane@a.com"));
    assert_eq!(
        h.calls.participation(&actor("jane@a.com")).unwrap().0,
        call.id
    );
    // Bob follows into the existing call; the voice call ends empty.
    let moved = h
        .calls
        .move_participant(&move_req("bob@a.com", open()), h.ids.next(), t(3))
        .unwrap();
    assert_eq!(
        describe(&moved.effects),
        [
            "left bob@a.com moved",
            "ended empty",
            "joined bob@a.com",
            "covered ConnId(2)",
            "moved"
        ]
    );
    assert_eq!(conns(audience(&moved.effects, 2)), [1, 2]);
}

#[test]
fn move_keeps_audio_flags_admits_video_within_the_cap_and_resets_server_flags() {
    let mut h = Harness::with(machine_with(caps(8, 2)));
    let mut cat = channel_req("cat@a.com", 3, LOUNGE, allowed(None, false));
    cat.flags.camera = true;
    h.join(cat, t(0)).unwrap();
    let mut jane = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    jane.flags = super::JoinFlags {
        muted: true,
        deafened: true,
        camera: true,
        video: None,
    };
    let jane = h.join(jane, t(0)).unwrap();
    let me = actor("jane@a.com");
    let mut screen = ofscp_core::ws::CallUpdate {
        call: jane.call.id,
        muted: None,
        deafened: None,
        camera: None,
        screen: Some(true),
    };
    h.calls.update(&me, conn(1), &screen).unwrap();
    let (g, c, m) = (id(GROUP), id(VOICE), actor(MODERATOR));
    h.calls
        .set_server_flags(&g, &c, &me, flags(Some(true), Some(true)), &m)
        .unwrap();
    let moved = h
        .calls
        .move_participant(&move_req("jane@a.com", open()), h.ids.next(), t(1))
        .unwrap();
    let p = moved.participant;
    assert!(p.muted && p.deafened, "self state kept");
    assert!(p.camera && !p.screen, "one track of room: the camera");
    assert!(!p.server_muted && !p.server_deafened, "a new participation");
    screen.call = h.calls.participation(&me).unwrap().0;
    assert_eq!(
        h.calls.update(&me, conn(1), &screen).unwrap_err(),
        CallError::VideoLimit
    );
}

/// A move never fails for the video cap (§9.5, *Video caps*): into a call
/// already at `maxVideoTracks`, the participant is admitted with `camera`
/// and `screen` both cleared, and cannot turn either back on there.
#[test]
fn move_into_a_call_with_no_video_room_clears_camera_and_screen() {
    let mut h = Harness::with(machine_with(caps(8, 2)));
    for (who, c) in [("cat@a.com", 3), ("dan@a.com", 4)] {
        let mut req = channel_req(who, c, LOUNGE, allowed(None, false));
        req.flags.camera = true;
        h.join(req, t(0)).unwrap();
    }
    let mut jane = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    jane.flags.camera = true;
    let jane = h.join(jane, t(0)).unwrap();
    let me = actor("jane@a.com");
    let mut update = ofscp_core::ws::CallUpdate {
        call: jane.call.id,
        muted: None,
        deafened: None,
        camera: None,
        screen: Some(true),
    };
    let p = h.calls.update(&me, conn(1), &update).unwrap().participant;
    assert!(p.camera && p.screen, "both tracks on before the move");

    let moved = h
        .calls
        .move_participant(&move_req("jane@a.com", open()), h.ids.next(), t(1))
        .unwrap();
    let p = &moved.participant;
    assert!(!p.camera, "no room for the camera");
    assert!(!p.screen, "no room for the screen");
    let Effect::Moved { call, .. } = moved.effects.last().unwrap() else {
        panic!("no call.moved")
    };
    let mine = call.participants.iter().find(|q| q.user == me).unwrap();
    assert!(!mine.camera && !mine.screen, "the snapshot shows them off");

    update.call = h.calls.participation(&me).unwrap().0;
    for (camera, screen) in [(Some(true), None), (None, Some(true))] {
        update.camera = camera;
        update.screen = screen;
        assert_eq!(
            h.calls.update(&me, conn(1), &update).unwrap_err(),
            CallError::VideoLimit
        );
    }
}

#[test]
fn move_refusals_come_in_the_route_order_and_change_nothing() {
    let mut h = Harness::with(machine_with(caps(2, 4)));
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, LOUNGE, t(0));
    h.enter("cat@a.com", 3, LOUNGE, t(0));
    let before = h.fingerprint();
    let mut refuse = |req: MoveRequest, want: CallError| {
        let ids = h.ids.next();
        assert_eq!(h.calls.move_participant(&req, ids, t(1)).unwrap_err(), want);
        assert_eq!(h.fingerprint(), before);
    };
    refuse(
        move_req("jane@a.com", MoveTarget::NotCallChannel),
        CallError::BadRequest,
    );
    refuse(
        move_req("jane@a.com", MoveTarget::Denied),
        CallError::Forbidden,
    );
    let mut same = move_req("jane@a.com", open());
    same.to_channel = id(VOICE);
    refuse(same, CallError::BadRequest);
    // Full under the topology's cap, before the suspended check.
    refuse(move_req("jane@a.com", open()), CallError::CallFull);
}

#[test]
fn move_ignores_call_limit_but_refuses_a_suspended_participant() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.join(
        channel_req("bob@a.com", 2, LOUNGE, allowed(Some(1), false)),
        t(0),
    )
    .unwrap();
    let limited = MoveTarget::Allowed {
        call_limit: limit_at(Some(1), 0),
    };
    h.calls.disconnect(conn(1));
    let before = h.fingerprint();
    let err = h
        .calls
        .move_participant(&move_req("jane@a.com", limited), h.ids.next(), t(1));
    assert_eq!(err.unwrap_err(), CallError::Conflict);
    assert_eq!(h.fingerprint(), before);
    // Resumed, the move succeeds past callLimit.
    let session = h.calls.participation(&actor("jane@a.com")).unwrap().1;
    let mut req = channel_req("jane@a.com", 4, VOICE, allowed(None, false));
    req.resume = Some(session);
    h.join(req, t(2)).unwrap();
    let moved = h
        .calls
        .move_participant(&move_req("jane@a.com", limited), h.ids.next(), t(3))
        .unwrap();
    let Effect::Moved { call, conn: c, .. } = moved.effects.last().unwrap() else {
        panic!()
    };
    assert_eq!(*c, conn(4));
    assert_eq!(call.participants.len(), 2);
    assert_eq!(
        call.limits.max_participants, 1,
        "limits still report callLimit"
    );
}

#[test]
fn end_call_ends_everyone_then_the_call_with_ended_by() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    h.enter("bob@a.com", 2, VOICE, t(1));
    let (g, c, m) = (id(GROUP), id(VOICE), actor(MODERATOR));
    let effects = h.calls.end_call(&g, &c, &m, t(30)).unwrap();
    assert_eq!(
        describe(&effects),
        [
            "left jane@a.com ended",
            "left bob@a.com ended",
            "ended ended"
        ]
    );
    let Event::CallEnded(ended) = events(&effects)[2] else {
        panic!()
    };
    assert_eq!(ended.ended_by, Some(m));
    assert_eq!(ended.duration, Some(30));
    assert_eq!(conns(audience(&effects, 2)), [1, 2]);
    assert!(h.calls.call_for(&scope(VOICE)).is_none());
    assert!(h.calls.participation(&actor("jane@a.com")).is_none());
}

#[test]
fn deleting_the_channel_ends_its_call_ended_without_ended_by() {
    let mut h = Harness::new();
    h.enter("jane@a.com", 1, VOICE, t(0));
    let effects = h.calls.channel_deleted(&id(GROUP), &id(VOICE), t(4));
    assert_eq!(describe(&effects), ["left jane@a.com ended", "ended ended"]);
    let Event::CallEnded(ended) = events(&effects)[1] else {
        panic!()
    };
    assert_eq!(ended.ended_by, None);
    assert!(h.calls.call_for(&scope(VOICE)).is_none());
}
