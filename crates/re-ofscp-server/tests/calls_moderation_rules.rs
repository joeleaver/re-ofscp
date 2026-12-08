//! Who may moderate a call, and in what order its refusals come (§9.6;
//! decisions 0014 and 0028): a body read only once the caller is
//! authorized, the group's `moderate` fallback, the owner rule, a
//! `{userRef}` not in the call, and the events a channel subscriber who is
//! not in the call hears. Real WebSockets and a real rhypedb; every
//! response and event validated against the spec's schemas.

mod common;

use axum::http::{HeaderValue, StatusCode, header};
use common::accounts::NOW;
use common::calls::{QUIET, World, call_def, participant_event, refused, send_text};
use common::groups::Party;
use common::groups::call;
use common::harness::{send, signed};
use common::{assert_valid, schema};
use serde_json::json;

/// Bodies that are not a valid `CallParticipantUpdate` or
/// `CallMoveRequest`.
const MALFORMED: &[&str] = &["nonsense", "{", "[]", r#"{"serverMuted": "yes"}"#];

/// A malformed `PATCH` body is `400` only for a caller who may moderate the
/// participant: `403` for a member without `call:mute` or `call:deafen`,
/// and `404` for someone who cannot read the channel (decision 0014: the
/// body must not be an oracle for outsiders).
#[tokio::test]
async fn a_malformed_patch_is_answered_after_authorization() {
    let w = World::new().await;
    let (_alice, _mia, _max) = w.full_call().await;
    let path = w.participant_path(&w.mia, "");
    for body in MALFORMED {
        let (s, p) = send_text(&w.env, &w.alice, "PATCH", &path, body).await;
        refused(s, &p, StatusCode::BAD_REQUEST);
        let (s, p) = send_text(&w.env, &w.max, "PATCH", &path, body).await;
        refused(s, &p, StatusCode::FORBIDDEN);
        let (s, p) = send_text(&w.env, &w.eve, "PATCH", &path, body).await;
        refused(s, &p, StatusCode::NOT_FOUND);
    }
    // A moderator who may not act on this participant (the owner) learns
    // nothing about the body either.
    let ada = w.member("ada", "admin").await;
    let owner = w.participant_path(&w.alice, "");
    let (s, p) = send_text(&w.env, &ada, "PATCH", &owner, "nonsense").await;
    refused(s, &p, StatusCode::FORBIDDEN);
}

/// The same for a move: authorized in the source channel first.
#[tokio::test]
async fn a_malformed_move_is_answered_after_authorization() {
    let w = World::new().await;
    let (_alice, _mia, _max) = w.full_call().await;
    let path = w.participant_path(&w.mia, "/move");
    for body in MALFORMED.iter().chain(&[r#"{"channelId": "no spaces"}"#]) {
        let (s, p) = send_text(&w.env, &w.alice, "POST", &path, body).await;
        refused(s, &p, StatusCode::BAD_REQUEST);
        let (s, p) = send_text(&w.env, &w.max, "POST", &path, body).await;
        refused(s, &p, StatusCode::FORBIDDEN);
        let (s, p) = send_text(&w.env, &w.eve, "POST", &path, body).await;
        refused(s, &p, StatusCode::NOT_FOUND);
    }
}

/// A body that is not JSON by its `Content-Type` is `415`, as on the other
/// JSON routes, and like any malformed body only once the caller is
/// authorized: `403` and `404` for the others (decision 0014).
#[tokio::test]
async fn a_non_json_body_is_415_after_authorization() {
    let w = World::new().await;
    let (_alice, _mia, _max) = w.full_call().await;
    let patch = w.participant_path(&w.mia, "");
    let moved = w.participant_path(&w.mia, "/move");
    let send = |who: &Party, method: &'static str, path: &str, kind: &'static str| {
        let mut req = signed(
            &who.key,
            &who.actor,
            &who.key_id,
            method,
            path,
            r#"{"serverMuted": true}"#,
            NOW,
        );
        req.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        let app = w.env.app.clone();
        async move { send(&app, req).await }
    };
    for (method, path) in [("PATCH", &patch), ("POST", &moved)] {
        let (s, p, _, _) = send(&w.alice, method, path, "text/plain").await;
        refused(s, &p, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (s, p, _, _) = send(&w.max, method, path, "text/plain").await;
        refused(s, &p, StatusCode::FORBIDDEN);
        let (s, p, _, _) = send(&w.eve, method, path, "text/plain").await;
        refused(s, &p, StatusCode::NOT_FOUND);
    }
    // Parameters and a `+json` type are JSON.
    let (s, p, _, _) = send(&w.alice, "PATCH", &patch, "application/json; charset=utf-8").await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let (s, p, _, _) = send(&w.alice, "PATCH", &patch, "application/merge-patch+json").await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

/// A server mute and a removal reach a subscriber of the channel who is
/// not in the call, each naming the moderator in `by` (§9.6, §9.8).
#[tokio::test]
async fn moderation_events_reach_subscribers_with_by() {
    let w = World::new().await;
    let mut watcher = w.watching(&w.max, "10.3.0.9").await;
    let mut alice = w.connect(&w.alice, "10.3.0.1").await;
    let mut mia = w.connect(&w.mia, "10.3.0.2").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;
    watcher.next_of("call.started").await;
    let joined = participant_event(&mut watcher).await;
    assert_eq!(joined["data"]["state"], "joined");

    let path = w.participant_path(&w.mia, "");
    let mute = json!({"serverMuted": true});
    let (s, p) = call(&w.env, Some(&w.alice), "PATCH", &path, Some(mute)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let e = participant_event(&mut watcher).await;
    assert_eq!(e["data"]["state"], "updated");
    assert_eq!(e["data"]["participant"]["serverMuted"], true);
    assert_eq!(e["data"]["by"], w.alice.actor.as_str());

    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    let e = participant_event(&mut watcher).await;
    assert_eq!(e["data"]["state"], "left");
    assert_eq!(e["data"]["reason"], "removed");
    assert_eq!(e["data"]["participant"]["user"], w.mia.actor.as_str());
    assert_eq!(e["data"]["by"], w.alice.actor.as_str());
}

/// An admin holds no `call:*` entry, only the group's `moderate`, which
/// every call action but `call:join` falls back to (§9.6): it may mute a
/// member and end the call, and `call.ended` names it in `endedBy`.
#[tokio::test]
async fn an_admin_moderates_through_the_moderate_fallback() {
    let w = World::new().await;
    let ada = w.member("ada", "admin").await;
    let (_alice, mut mia, mut max) = w.full_call().await;

    let mute = json!({"serverMuted": true});
    let path = w.participant_path(&w.mia, "");
    let (s, p) = call(&w.env, Some(&ada), "PATCH", &path, Some(mute)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_valid(&call_def("CallParticipant"), &p);
    let e = participant_event(&mut mia).await;
    assert_eq!(e["data"]["by"], ada.actor.as_str());

    let (s, p) = call(&w.env, Some(&ada), "POST", &w.path("/call/end"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    for c in [&mut mia, &mut max] {
        let ended = c.next_of("call.ended").await;
        assert_valid(&schema("ws/call-ended.json"), &ended);
        assert_eq!(ended["data"]["reason"], "ended");
        assert_eq!(ended["data"]["endedBy"], ada.actor.as_str());
    }
}

/// The owner is never a moderation target (§9.6, as §5.7): an admin with
/// `moderate` may neither mute nor move it, and nothing is heard.
#[tokio::test]
async fn an_admin_cannot_mute_or_move_the_owner() {
    let w = World::new().await;
    let ada = w.member("ada", "admin").await;
    let other = w.call_channel("two").await;
    let (mut alice, mut mia, _max) = w.full_call().await;

    let mute = json!({"serverMuted": true});
    let path = w.participant_path(&w.alice, "");
    let (s, p) = call(&w.env, Some(&ada), "PATCH", &path, Some(mute)).await;
    refused(s, &p, StatusCode::FORBIDDEN);
    let to = json!({"channelId": other});
    let path = w.participant_path(&w.alice, "/move");
    let (s, p) = call(&w.env, Some(&ada), "POST", &path, Some(to)).await;
    refused(s, &p, StatusCode::FORBIDDEN);
    assert!(alice.silent_for(QUIET).await, "the owner heard something");
    assert!(mia.silent_for(QUIET).await, "a peer heard something");
    let snap = w.snapshot(&w.alice).await;
    let owner = snap["participants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user"] == w.alice.actor.as_str())
        .cloned()
        .unwrap();
    assert_eq!(owner["serverMuted"], false);
}

/// Every participant route answers `404` for a `{userRef}` who is not in
/// the call, before any permission is weighed (§9.6).
#[tokio::test]
async fn moderating_a_non_participant_is_not_found() {
    let w = World::new().await;
    let other = w.call_channel("two").await;
    let mut alice = w.connect(&w.alice, "10.3.1.1").await;
    let mut mia = w.connect(&w.mia, "10.3.1.2").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;

    let path = w.participant_path(&w.max, "");
    let mute = json!({"serverMuted": true});
    let (s, p) = call(&w.env, Some(&w.alice), "PATCH", &path, Some(mute)).await;
    refused(s, &p, StatusCode::NOT_FOUND);
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &path, None).await;
    refused(s, &p, StatusCode::NOT_FOUND);
    let to = json!({"channelId": other});
    let path = w.participant_path(&w.max, "/move");
    let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, Some(to)).await;
    refused(s, &p, StatusCode::NOT_FOUND);
    // Even to a caller without the permission: `404` comes first.
    let path = w.participant_path(&w.eve, "");
    let (s, p) = call(&w.env, Some(&w.max), "DELETE", &path, None).await;
    refused(s, &p, StatusCode::NOT_FOUND);
}

/// A removal is not a ban (§9.6): the removed participant may join again.
#[tokio::test]
async fn a_removed_participant_can_rejoin() {
    let w = World::new().await;
    let (mut alice, mut mia, _max) = w.full_call().await;
    let path = w.participant_path(&w.mia, "");
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    let left = participant_event(&mut mia).await;
    assert_eq!(left["data"]["reason"], "removed");
    participant_event(&mut alice).await;

    let ack = w.join_call(&mut mia, json!({})).await;
    assert_ne!(
        ack["data"]["session"], left["data"]["participant"]["session"],
        "a new session"
    );
    let e = participant_event(&mut alice).await;
    assert_eq!(e["data"]["state"], "joined");
    assert_eq!(e["data"]["participant"]["user"], w.mia.actor.as_str());
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}
