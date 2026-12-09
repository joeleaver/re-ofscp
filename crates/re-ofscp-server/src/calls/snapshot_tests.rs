//! The read side (§9.2, §9.6): the call object, the channel summary, the
//! limits a call reports, and the policy's checks (§9.1, §9.3).

use std::num::NonZeroU32;
use std::time::Duration;

use ofscp_core::wire::{CallScope, CallState, CallTopology};
use serde_json::json;

use super::test_support::*;
use super::{CallError, DEFAULT_GRACE, MAX_GRACE, Policy, PolicyError};

#[test]
fn a_channel_with_no_call_summarises_inactive() {
    let h = Harness::new();
    let summary = h.calls.summary(&id(GROUP), &id(VOICE));
    assert_eq!(
        serde_json::to_value(summary).unwrap(),
        json!({ "state": "inactive" })
    );
    assert!(h.calls.call_for(&scope(VOICE)).is_none());
}

#[test]
fn an_active_summary_lists_who_is_in_the_room() {
    let mut h = Harness::new();
    let jane = h.enter("jane@a.com", 1, VOICE, t(0));
    let mut bob = channel_req("bob@b.com", 2, VOICE, allowed(None, false));
    bob.flags.muted = true;
    bob.flags.camera = true;
    h.join(bob, t(5)).unwrap();
    let summary = h.calls.summary(&id(GROUP), &id(VOICE));
    assert_eq!(
        serde_json::to_value(summary).unwrap(),
        json!({
            "state": "active",
            "id": jane.call.id.as_str(),
            "startedAt": "2026-12-07T16:00:00Z",
            "participants": [
                { "user": "jane@a.com", "muted": false, "deafened": false,
                  "camera": false, "screen": false },
                { "user": "bob@b.com", "muted": true, "deafened": false,
                  "camera": true, "screen": false }
            ]
        })
    );
    // Another channel of the group, and the same channel id in another
    // group, have no call.
    assert_eq!(
        h.calls.summary(&id(GROUP), &id(LOUNGE)).state,
        CallState::Inactive
    );
    assert_eq!(
        h.calls.summary(&id("grp_2"), &id(VOICE)).state,
        CallState::Inactive
    );
}

#[test]
fn the_call_object_matches_the_spec_example_shape() {
    let mut h = Harness::new();
    let mut req = channel_req("jane@a.com", 1, VOICE, allowed(None, false));
    req.flags.video = Some(true);
    req.flags.camera = true;
    let joined = h.join(req, t(0)).unwrap();
    let wire = serde_json::to_value(&joined.call).unwrap();
    assert_eq!(
        wire,
        json!({
            "id": "call_1",
            "kind": "channel",
            "groupId": GROUP,
            "channelId": VOICE,
            "state": "active",
            "topology": "mesh",
            "video": true,
            "startedBy": "jane@a.com",
            "startedAt": "2026-12-07T16:00:00Z",
            "limits": { "maxParticipants": 8, "maxVideoTracks": 4 },
            "participants": [{
                "session": "cps_1",
                "user": "jane@a.com",
                "role": "participant",
                "joinedAt": "2026-12-07T16:00:00Z",
                "muted": false,
                "deafened": false,
                "camera": true,
                "screen": false,
                "serverMuted": false,
                "serverDeafened": false
            }],
            "metadata": []
        })
    );
    assert_eq!(h.calls.call(&joined.call.id), Some(joined.call.clone()));
    assert_eq!(h.calls.call_for(&scope(VOICE)), Some(joined.call));
}

#[test]
fn a_direct_call_object_names_its_conversation() {
    let mut h = Harness::new();
    let req = direct_req(
        "jane@a.com",
        1,
        dm("jane@a.com", "bob@b.com"),
        Some("bob@b.com"),
    );
    let joined = h.join(req, t(0)).unwrap();
    let wire = serde_json::to_value(&joined.call).unwrap();
    assert_eq!(wire["kind"], "direct");
    assert_eq!(wire["dmId"], dm("jane@a.com", "bob@b.com").as_str());
    assert_eq!(wire["state"], "ringing");
    assert!(wire.get("groupId").is_none());
    assert!(wire.get("video").is_none(), "no hint sent, none stored");
    let scope = CallScope::Direct {
        dm_id: dm("jane@a.com", "bob@b.com"),
    };
    assert_eq!(h.calls.call_for(&scope), Some(joined.call));
}

#[test]
fn limits_report_the_lower_of_the_cap_and_call_limit() {
    let mut h = Harness::with(machine_with(caps(4, 2)));
    let low = h
        .join(
            channel_req("jane@a.com", 1, VOICE, allowed(Some(3), false)),
            t(0),
        )
        .unwrap();
    assert_eq!(low.call.limits.max_participants, 3);
    assert_eq!(low.call.limits.max_video_tracks, 2);
    let high = h
        .join(
            channel_req("bob@a.com", 2, LOUNGE, allowed(Some(9), false)),
            t(0),
        )
        .unwrap();
    assert_eq!(high.call.limits.max_participants, 4);
    // Lifting the limit restores the cap.
    h.calls
        .set_call_limit(&id(GROUP), &id(VOICE), limit_at(None, 1));
    assert_eq!(
        h.calls
            .call_for(&scope(VOICE))
            .unwrap()
            .limits
            .max_participants,
        4
    );
}

#[test]
fn a_join_refreshes_the_call_limit_the_shell_read() {
    let mut h = Harness::new();
    h.join(
        channel_req("jane@a.com", 1, VOICE, allowed_at(Some(5), false, 1)),
        t(0),
    )
    .unwrap();
    let bob = h
        .join(
            channel_req("bob@a.com", 2, VOICE, allowed_at(Some(3), false, 2)),
            t(1),
        )
        .unwrap();
    assert_eq!(bob.call.limits.max_participants, 3);
}

#[test]
fn a_channel_call_gets_sfu_when_offered() {
    let policy = Policy::new(
        Some(mesh()),
        Some(caps(25, 16)),
        NonZeroU32::new(RING),
        DEFAULT_GRACE,
    );
    let mut h = Harness::with(super::Calls::new(policy.unwrap()));
    let joined = h.enter("jane@a.com", 1, VOICE, t(0));
    assert_eq!(joined.call.topology, CallTopology::Sfu);
    assert_eq!(joined.call.limits.max_participants, 25);
    let req = direct_req(
        "jane@a.com",
        1,
        dm("jane@a.com", "bob@b.com"),
        Some("bob@b.com"),
    );
    assert_eq!(h.join(req, t(1)).unwrap().call.topology, CallTopology::Mesh);
}

#[test]
fn the_policy_refuses_what_the_spec_rules_out() {
    let ring = NonZeroU32::new(RING);
    assert_eq!(
        Policy::new(None, None, ring, DEFAULT_GRACE).unwrap_err(),
        PolicyError::NoTopology
    );
    assert_eq!(
        Policy::new(Some(caps(1, 1)), None, ring, DEFAULT_GRACE).unwrap_err(),
        PolicyError::TooFewParticipants
    );
    assert_eq!(
        Policy::new(Some(mesh()), Some(caps(1, 1)), ring, DEFAULT_GRACE).unwrap_err(),
        PolicyError::TooFewParticipants
    );
    let over = MAX_GRACE + Duration::from_millis(1);
    assert_eq!(
        Policy::new(Some(mesh()), None, ring, over).unwrap_err(),
        PolicyError::Grace
    );
    assert_eq!(
        Policy::new(Some(mesh()), None, ring, Duration::ZERO).unwrap_err(),
        PolicyError::Grace
    );
    let ok = Policy::new(Some(mesh()), None, ring, MAX_GRACE).unwrap();
    assert!(ok.direct_calls());
    assert_eq!(ok.ring(), Some(Duration::from_secs(45)));
    assert_eq!(ok.grace(), MAX_GRACE);
    assert_eq!(DEFAULT_GRACE, Duration::from_secs(15));
    let no_direct = Policy::new(Some(mesh()), None, None, DEFAULT_GRACE).unwrap();
    assert!(!no_direct.direct_calls());
}

#[test]
fn every_error_maps_to_its_registry_code_and_status() {
    let cases = [
        (CallError::BadRequest, "bad_request", 400),
        (CallError::NotFound, "not_found", 404),
        (CallError::Forbidden, "forbidden", 403),
        (CallError::DmRefused, "dm_refused", 403),
        (CallError::DmRequestPending, "dm_request_pending", 403),
        (CallError::CallFull, "call_full", 409),
        (CallError::VideoLimit, "video_limit", 409),
        (CallError::Conflict, "conflict", 409),
        (
            CallError::TooManyRequests {
                retry_after_secs: 1,
            },
            "too_many_requests",
            429,
        ),
        (
            CallError::ServiceUnavailable {
                retry_after_secs: 1,
                cause: crate::calls::Unavailable::Egress,
            },
            "service_unavailable",
            503,
        ),
    ];
    for (err, code, status) in cases {
        assert_eq!((err.code(), err.status()), (code, status));
        assert_eq!(err.to_string(), code);
        // A registry code: one ofscp-core's `ErrorCode` names, so a
        // client can branch on it (§7.3).
        let named = ofscp_core::wire::ErrorCode::from(code);
        assert!(named.is_known(), "{code}");
        assert_eq!(named.status(), Some(status), "{code}");
    }
}
