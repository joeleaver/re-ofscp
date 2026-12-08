//! Call moderation and the call REST surface (§9.6, §9.8; decision 0028):
//! server mute and deafen, removal, moving a participant to another `call`
//! channel and ending the call, each with and without its `call:*`
//! permission; the snapshot routes; problem+json on every refusal.

mod common;

use axum::http::StatusCode;
use common::calls::{QUIET, World, participant_event};
use common::groups::{Party, call, create_channel, id};
use common::ws::Client;
use common::{SCHEMA_ID_BASE, assert_valid, schema, schema_value};
use serde_json::{Value, json};

/// The participant route for `who`, with `rest` appended.
fn participant(w: &World, who: &Party, rest: &str) -> String {
    w.path(&format!("/call/participants/{}{rest}", who.actor))
}

/// A problem+json refusal with `status`.
fn refused(s: StatusCode, body: &Value, status: StatusCode) {
    assert_eq!(s, status, "{body}");
    assert_valid(&schema("problem-details.json"), body);
    assert_eq!(body["status"], status.as_u16());
}

/// A validator for `defs/calls.json#/$defs/<name>`.
fn call_def(name: &str) -> jsonschema::Validator {
    schema_value(json!({
        "$id": format!("{SCHEMA_ID_BASE}call-def-{name}.json"),
        "$ref": format!("./defs/calls.json#/$defs/{name}"),
    }))
}

/// alice, mia and max in the call; alice's and mia's connections.
async fn full_call(w: &World) -> (Client, Client, Client) {
    let mut alice = w.connect(&w.alice, "10.2.0.1").await;
    let mut mia = w.connect(&w.mia, "10.2.0.2").await;
    let mut max = w.connect(&w.max, "10.2.0.3").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;
    w.join_call(&mut max, json!({})).await;
    participant_event(&mut alice).await;
    participant_event(&mut mia).await;
    (alice, mia, max)
}

#[tokio::test]
async fn server_mute_needs_its_permission() {
    let w = World::new().await;
    let (mut alice, mut mia, _max) = full_call(&w).await;
    let path = participant(&w, &w.mia, "");

    // max, a plain member, may not.
    let body = json!({"serverMuted": true});
    let (s, p) = call(&w.env, Some(&w.max), "PATCH", &path, Some(body.clone())).await;
    refused(s, &p, StatusCode::FORBIDDEN);
    assert!(alice.silent_for(QUIET).await);

    // alice, the owner, may.
    let (s, p) = call(&w.env, Some(&w.alice), "PATCH", &path, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_valid(&call_def("CallParticipant"), &p);
    assert_eq!(p["serverMuted"], true);
    for c in [&mut alice, &mut mia] {
        let e = participant_event(c).await;
        assert_eq!(e["data"]["state"], "updated");
        assert_eq!(e["data"]["participant"]["serverMuted"], true);
        assert_eq!(e["data"]["by"], w.alice.actor.as_str());
    }

    // An empty update is refused.
    let (s, p) = call(&w.env, Some(&w.alice), "PATCH", &path, Some(json!({}))).await;
    refused(s, &p, StatusCode::BAD_REQUEST);
}

/// A channel entry granting `call:mute` to members lets max mute mia, but
/// not deafen her (`call:deafen` is still `moderate`), and never the owner.
#[tokio::test]
async fn a_channel_grant_widens_who_may_mute() {
    let w = World::new().await;
    let (_alice, mut mia, _max) = full_call(&w).await;
    let grant = json!({"permissions": {"call:mute": ["member"]}});
    let (s, ch) = call(&w.env, Some(&w.alice), "PATCH", &w.path(""), Some(grant)).await;
    assert_eq!(s, StatusCode::OK, "{ch}");

    let mute = json!({"serverMuted": true});
    let (s, p) = call(
        &w.env,
        Some(&w.max),
        "PATCH",
        &participant(&w, &w.mia, ""),
        Some(mute.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(
        participant_event(&mut mia).await["data"]["participant"]["serverMuted"],
        true
    );

    let deafen = json!({"serverDeafened": true});
    let (s, p) = call(
        &w.env,
        Some(&w.max),
        "PATCH",
        &participant(&w, &w.mia, ""),
        Some(deafen),
    )
    .await;
    refused(s, &p, StatusCode::FORBIDDEN);
    let (s, p) = call(
        &w.env,
        Some(&w.max),
        "PATCH",
        &participant(&w, &w.alice, ""),
        Some(mute),
    )
    .await;
    refused(s, &p, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn removal_needs_its_permission() {
    let w = World::new().await;
    let (mut alice, mut mia, _max) = full_call(&w).await;
    let path = participant(&w, &w.mia, "");
    let (s, p) = call(&w.env, Some(&w.max), "DELETE", &path, None).await;
    refused(s, &p, StatusCode::FORBIDDEN);

    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    for c in [&mut alice, &mut mia] {
        let e = participant_event(c).await;
        assert_eq!(e["data"]["state"], "left");
        assert_eq!(e["data"]["reason"], "removed");
        assert_eq!(e["data"]["participant"]["user"], w.mia.actor.as_str());
    }
    // Gone now: a second removal finds nobody.
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &path, None).await;
    refused(s, &p, StatusCode::NOT_FOUND);
}

/// A move ends the participation here (`moved`, with `movedTo`) and hands
/// the participant a new session in the other channel (`call.moved`).
#[tokio::test]
async fn a_move_needs_its_permission_and_a_call_channel() {
    let w = World::new().await;
    let other = id(&create_channel(
        &w.env,
        &w.alice,
        &w.g,
        json!({"type": "call", "name": "two"}),
    )
    .await);
    let text =
        id(&create_channel(&w.env, &w.alice, &w.g, json!({"type": "text", "name": "t"})).await);
    let (mut alice, mut mia, _max) = full_call(&w).await;
    let path = participant(&w, &w.mia, "/move");

    let (s, p) = call(
        &w.env,
        Some(&w.max),
        "POST",
        &path,
        Some(json!({"channelId": other})),
    )
    .await;
    refused(s, &p, StatusCode::FORBIDDEN);
    let (s, p) = call(
        &w.env,
        Some(&w.alice),
        "POST",
        &path,
        Some(json!({"channelId": text})),
    )
    .await;
    refused(s, &p, StatusCode::BAD_REQUEST);

    let (s, p) = call(
        &w.env,
        Some(&w.alice),
        "POST",
        &path,
        Some(json!({"channelId": other})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_valid(&call_def("CallParticipant"), &p);
    let moved = mia.next_of("call.moved").await;
    assert_valid(&schema("ws/call-moved.json"), &moved);
    assert_eq!(moved["data"]["call"]["channelId"], other.as_str());
    assert_eq!(moved["data"]["session"], p["session"]);
    let e = participant_event(&mut alice).await;
    assert_eq!(e["data"]["state"], "left");
    assert_eq!(e["data"]["reason"], "moved");
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn ending_the_call_needs_its_permission() {
    let w = World::new().await;
    let (_alice, mut mia, mut max) = full_call(&w).await;
    let path = w.path("/call/end");
    let (s, p) = call(&w.env, Some(&w.max), "POST", &path, None).await;
    refused(s, &p, StatusCode::FORBIDDEN);

    let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    for c in [&mut mia, &mut max] {
        let ended = c.next_of("call.ended").await;
        assert_valid(&schema("ws/call-ended.json"), &ended);
        assert_eq!(ended["data"]["reason"], "ended");
    }
    assert_eq!(w.snapshot(&w.alice).await, json!({"state": "inactive"}));
    let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, None).await;
    refused(s, &p, StatusCode::NOT_FOUND);
}

/// The snapshot routes: a text channel has no call, and direct calls are
/// not hosted (`directCalls` is not advertised), so a DM's call is `404`
/// for a signed caller and `401` unsigned.
#[tokio::test]
async fn the_snapshot_routes_answer_what_is_hosted() {
    let w = World::new().await;
    let text =
        id(&create_channel(&w.env, &w.alice, &w.g, json!({"type": "text", "name": "t"})).await);
    let path = format!("/api/groups/{}/channels/{text}/call", w.g);
    let (s, p) = call(&w.env, Some(&w.alice), "GET", &path, None).await;
    refused(s, &p, StatusCode::NOT_FOUND);

    let dm = "/api/dms/dm_0123456789abcdef/call";
    let (s, p) = call(&w.env, Some(&w.alice), "GET", dm, None).await;
    refused(s, &p, StatusCode::NOT_FOUND);
    let (s, p) = call(&w.env, None, "GET", dm, None).await;
    refused(s, &p, StatusCode::UNAUTHORIZED);
}

/// Deleting a `call` channel ends its call for everyone in it (§9.6).
#[tokio::test]
async fn deleting_the_channel_ends_its_call() {
    let w = World::new().await;
    let (_alice, mut mia, mut max) = full_call(&w).await;
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &w.path(""), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    for c in [&mut mia, &mut max] {
        let ended = c.next_of("call.ended").await;
        assert_valid(&schema("ws/call-ended.json"), &ended);
        assert_eq!(ended["data"]["channelId"], w.c.as_str());
    }
}
