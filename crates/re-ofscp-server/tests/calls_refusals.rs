//! Refused call commands over a real WebSocket (§7.3, §9.3, §9.8; decision
//! 0028): `call.join`'s refusals in the order §9.3 gives, commands on a
//! call the connection is not in, and a subscriber that cannot read the
//! channel hearing nothing of its call. Every error frame is validated
//! against the spec's `ws/error.json`.

mod common;

use axum::http::StatusCode;
use common::calls::{QUIET, World, error_for, ice_signal, participant_event, refusal_code};
use common::groups::{call, create_channel, id};
use serde_json::{Value, json};

/// Each `call.join` refusal, and that it left the actor in no call.
#[tokio::test]
async fn join_refusals_come_in_the_order_of_section_9_3() {
    let w = World::new().await;
    let channel = |body: Value| create_channel(&w.env, &w.alice, &w.g, body);
    let hidden = id(&channel(json!({
        "type": "call", "name": "hidden", "permissions": {"view": ["admin"]}
    }))
    .await);
    let stage = id(&channel(json!({
        "type": "call", "name": "stage", "permissions": {"call:join": ["admin"]}
    }))
    .await);
    let text = id(&channel(json!({"type": "text", "name": "chat"})).await);
    let dm = format!("dm_{}", "a".repeat(64));

    let mut mia = w.connect(&w.mia, "10.6.0.2").await;
    for (data, code) in [
        (w.join_data_for("chn_nonesuch"), "not_found"),
        (w.join_data_for(&hidden), "not_found"),
        (json!({"dmId": dm, "muted": false}), "not_found"),
        (w.join_data_for(&text), "bad_request"),
        (w.join_data_for(&stage), "forbidden"),
    ] {
        let id = mia.command("call.join", data.clone()).await;
        assert_eq!(refusal_code(&mut mia, &id).await, code, "{data}");
    }
    let hub = w.env.state.calls.as_ref().unwrap();
    assert_eq!(hub.book().lock().participation(&w.mia.id()), None);
    // The hidden channel's call is not even there to the outsider's eye.
    let path = format!("/api/groups/{}/channels/{hidden}/call", w.g);
    let (s, _) = call(&w.env, Some(&w.mia), "GET", &path, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Commands on a call the connection is not in, or to a session that is
/// not in it, are `not_found` (§9.3, §9.4), and nothing is relayed.
#[tokio::test]
async fn commands_on_a_call_not_joined_are_not_found() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.6.1.1").await;
    let mut mia = w.connect(&w.mia, "10.6.1.2").await;
    let mut max = w.connect(&w.max, "10.6.1.3").await;
    let call_id = w.join_call(&mut alice, json!({})).await["data"]["call"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    let id = mia
        .command("call.signal", ice_signal(&call_id, "cps_nonesuch"))
        .await;
    assert_eq!(refusal_code(&mut mia, &id).await, "not_found");
    for kind in ["call.leave", "call.decline"] {
        let id = max.command(kind, json!({"call": call_id})).await;
        let e = error_for(&mut max, &id).await;
        assert_eq!(e["data"]["code"], "not_found", "{kind}: {e}");
        assert_eq!(e["data"]["status"], 404, "{kind}: {e}");
    }
    assert!(alice.silent_for(QUIET).await, "something was heard");
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// A subscriber whose read of the channel a `view` list takes away hears
/// no `call.*` event from then on, while one who still reads it hears the
/// joins and leaves (§9.8, security requirement 5).
#[tokio::test]
async fn a_subscriber_narrowed_out_by_view_hears_no_call_events() {
    let w = World::new().await;
    let ada = w.member("ada", "admin").await;
    let mut narrowed = w.watching(&w.max, "10.6.2.3").await;
    let mut reader = w.watching(&ada, "10.6.2.4").await;

    let view = json!({"permissions": {"view": ["admin"]}});
    let (s, ch) = call(&w.env, Some(&w.alice), "PATCH", &w.path(""), Some(view)).await;
    assert_eq!(s, StatusCode::OK, "{ch}");

    let mut alice = w.connect(&w.alice, "10.6.2.1").await;
    let mut admin = w.connect(&ada, "10.6.2.5").await;
    let call_id = w.join_call(&mut alice, json!({})).await["data"]["call"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    w.join_call(&mut admin, json!({})).await;
    for c in [&mut admin, &mut alice] {
        let id = c.command("call.leave", json!({"call": call_id})).await;
        assert_eq!(c.next_of("call.left").await["correlationId"], id);
    }

    for kind in [
        "call.started",
        "call.participant",
        "call.participant",
        "call.ended",
    ] {
        let e = reader.next_of(kind).await;
        assert_eq!(e["type"], kind);
    }
    let heard: Vec<Value> = narrowed.events_for(QUIET).await;
    assert!(
        !heard
            .iter()
            .any(|e| e["type"].as_str().is_some_and(|t| t.starts_with("call."))),
        "a narrowed-out subscriber heard the call: {heard:?}"
    );
}
