//! A call participation over time (§9.3, §9.5, §9.6, §9.9; decision
//! 0028): a dropped connection and its resume within the grace, the grace
//! running out, access lost mid-call, `callLimit` and the topology cap, and
//! the rate and size limits on call commands. Real WebSockets and a real
//! rhypedb; every event validated against the spec's schemas.

mod common;

use axum::http::StatusCode;
use common::calls::{GRACE, QUIET, World, error_for, ice_signal, participant_event};
use common::groups::call;
use common::members::kick;
use common::ws::Got;
use common::{assert_valid, schema};
use serde_json::{Value, json};

fn str_of(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

/// A dropped connection suspends the participation silently; a `resume`
/// from a new connection within the grace rebinds it, keeping the session
/// and the TURN credentials it was given, and the others hear it as
/// `updated` with `resumed: true` before any signal from it, even one sent
/// without waiting for the ack (§9.3, *Reconnecting*; lost-conn/ofscp#74).
#[tokio::test]
async fn a_resume_within_the_grace_keeps_the_session() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.1.0.1").await;
    let mut mia = w.connect(&w.mia, "10.1.0.2").await;
    let own = w.join_call(&mut alice, json!({})).await;
    let call_id = str_of(&own["data"]["call"]["id"]);
    let alice_session = str_of(&own["data"]["session"]);
    let first = w.join_call(&mut mia, json!({})).await;
    let session = str_of(&first["data"]["session"]);
    participant_event(&mut alice).await;

    drop(mia);
    assert!(
        alice.silent_for(QUIET).await,
        "a suspension is not announced"
    );
    let snap = w.snapshot(&w.alice).await;
    assert_eq!(
        snap["participants"].as_array().unwrap().len(),
        2,
        "still in"
    );

    let mut back = w.connect(&w.mia, "10.1.0.3").await;
    // The resume and a signal go out back to back.
    let join = back
        .command("call.join", w.join_data(json!({"resume": session})))
        .await;
    back.command("call.signal", ice_signal(&call_id, &alice_session))
        .await;
    let e = alice
        .next_of_any(&["call.participant", "call.signal"])
        .await;
    assert_eq!(e["type"], "call.participant", "{e}");
    assert_valid(&schema("ws/call-participant.json"), &e);
    assert_eq!(e["data"]["state"], "updated");
    assert_eq!(e["data"]["resumed"], true, "{e}");
    assert_eq!(e["data"]["participant"]["session"], session.as_str());
    let signal = alice.next_of("call.signal").await;
    assert_eq!(signal["data"]["from"], session.as_str());
    let ack = back.next_of("call.joined").await;
    assert_eq!(ack["correlationId"], join);
    assert_valid(&schema("ws/call-joined.json"), &ack);
    assert_eq!(ack["data"]["session"], session.as_str(), "the same session");
    assert_eq!(
        ack["data"]["iceServers"], first["data"]["iceServers"],
        "the credentials it already holds"
    );
    // Any other `updated` carries no `resumed`.
    back.command("call.update", json!({"call": call_id, "muted": true}))
        .await;
    let e = participant_event(&mut alice).await;
    assert_eq!(e["data"]["state"], "updated");
    assert!(e["data"].get("resumed").is_none(), "{e}");

    // Past the old grace, nothing ends: the resume cancelled it.
    tokio::time::sleep(GRACE + QUIET).await;
    assert!(alice.silent_for(QUIET).await);
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// A participation not resumed within the grace ends (`disconnected`).
#[tokio::test]
async fn the_grace_running_out_ends_the_participation() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.1.1.1").await;
    let mut mia = w.connect(&w.mia, "10.1.1.2").await;
    w.join_call(&mut alice, json!({})).await;
    let session = str_of(&w.join_call(&mut mia, json!({})).await["data"]["session"]);
    participant_event(&mut alice).await;

    drop(mia);
    let e = participant_event(&mut alice).await;
    assert_eq!(e["data"]["state"], "left");
    assert_eq!(e["data"]["reason"], "disconnected");
    assert_eq!(e["data"]["participant"]["session"], session.as_str());
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // A late resume is a fresh join with a new session.
    let mut back = w.connect(&w.mia, "10.1.1.3").await;
    let ack = w.join_call(&mut back, json!({"resume": session})).await;
    assert_ne!(ack["data"]["session"], session.as_str());
}

/// Losing read access mid-call ends the participation (`access`, §9.3),
/// for everyone to hear, the participant included.
#[tokio::test]
async fn losing_access_mid_call_ends_the_participation() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.1.2.1").await;
    let mut mia = w.connect(&w.mia, "10.1.2.2").await;
    w.join_call(&mut alice, json!({})).await;
    let session = str_of(&w.join_call(&mut mia, json!({})).await["data"]["session"]);
    participant_event(&mut alice).await;

    assert_eq!(
        kick(&w.env, &w.alice, &w.g, &w.mia.actor).await,
        StatusCode::NO_CONTENT
    );
    for c in [&mut alice, &mut mia] {
        let e = participant_event(c).await;
        assert_eq!(e["data"]["state"], "left");
        assert_eq!(e["data"]["reason"], "access");
        assert_eq!(e["data"]["participant"]["session"], session.as_str());
    }
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // And she cannot come back.
    let id = mia.command("call.join", w.join_data(json!({}))).await;
    let e = error_for(&mut mia, &id).await;
    assert_eq!(e["data"]["status"], 404, "{e}");
}

/// `callLimit` caps a call's participants (§9.6): `call_full` past it,
/// lifted by a PATCH to `null`. Only positive integers on `call` channels.
#[tokio::test]
async fn call_limit_caps_the_call() {
    let w = World::new().await;
    let channel = w.path("");
    let patch = |limit: Value| json!({"callLimit": limit});
    let (s, ch) = call(
        &w.env,
        Some(&w.alice),
        "PATCH",
        &channel,
        Some(patch(json!(2))),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_valid(&schema("channel.json"), &ch);
    assert_eq!(ch["callLimit"], 2);
    for bad in [json!(0), json!(-1), json!(1.5), json!("2")] {
        let (s, body) = call(&w.env, Some(&w.alice), "PATCH", &channel, Some(patch(bad))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    }
    let (s, ch) = call(&w.env, Some(&w.alice), "GET", &channel, None).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["callLimit"], 2, "a refused PATCH changed the channel");
    let channels = format!("/api/groups/{}/channels", w.g);
    let body = json!({"type": "text", "name": "general", "callLimit": 3});
    let (s, _) = call(&w.env, Some(&w.alice), "POST", &channels, Some(body)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "callLimit on a text channel");
    // On a text channel any `callLimit` member is refused, `null` included,
    // and the refusal changes nothing (§5.5).
    let body = json!({"type": "text", "name": "general"});
    let (s, text) = call(&w.env, Some(&w.alice), "POST", &channels, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{text}");
    let text_path = format!("{channels}/{}", text["id"].as_str().unwrap());
    for limit in [json!(3), Value::Null] {
        let body = json!({"name": "renamed", "callLimit": limit});
        let (s, body) = call(&w.env, Some(&w.alice), "PATCH", &text_path, Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    }
    let (s, after) = call(&w.env, Some(&w.alice), "GET", &text_path, None).await;
    assert_eq!(s, StatusCode::OK, "{after}");
    assert_eq!(after, text, "a refused PATCH changed the text channel");

    let mut alice = w.connect(&w.alice, "10.1.3.1").await;
    let mut mia = w.connect(&w.mia, "10.1.3.2").await;
    let mut max = w.connect(&w.max, "10.1.3.3").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;
    let id = max.command("call.join", w.join_data(json!({}))).await;
    let e = error_for(&mut max, &id).await;
    assert_eq!(
        (&e["data"]["code"], &e["data"]["status"]),
        (&json!("call_full"), &json!(409))
    );
    let snap = w.snapshot(&w.alice).await;
    assert_eq!(snap["participants"].as_array().unwrap().len(), 2);

    let (s, ch) = call(
        &w.env,
        Some(&w.alice),
        "PATCH",
        &channel,
        Some(patch(Value::Null)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert!(ch.get("callLimit").is_none(), "{ch}");
    w.join_call(&mut max, json!({})).await;
}

/// Joins, updates and declines share a per-actor bucket (burst 10, 1/s),
/// keyed on the actor, never the address.
#[tokio::test]
async fn joins_and_updates_are_rate_limited_per_actor() {
    let w = World::new().await;
    let mut mia = w.connect(&w.mia, "10.1.4.1").await;
    let mut alice = w.connect(&w.alice, "10.1.4.1").await;
    let call_id = str_of(&w.join_call(&mut mia, json!({})).await["data"]["call"]["id"]);
    let update = |muted: bool| json!({"call": call_id, "muted": muted});
    let mut refused = None;
    for i in 0..12 {
        let id = mia.command("call.update", update(i % 2 == 0)).await;
        let e = mia.next_of_any(&["call.updated", "error"]).await;
        assert_eq!(e["correlationId"], id);
        if e["type"] == "error" {
            refused = Some((i, e));
            break;
        }
    }
    let (i, e) = refused.expect("the bucket ran out");
    assert_valid(&schema("ws/error.json"), &e);
    assert_eq!(e["data"]["code"], "too_many_requests", "{e}");
    assert!(
        (8..=10).contains(&i),
        "the join and about nine updates fit: refused at {i}"
    );

    // alice, from the same address, has her own bucket.
    w.join_call(&mut alice, json!({})).await;
}

/// `call.signal` has its own bucket (at least 50 a second, §9.9) and a
/// 128 KiB cap answered with `payload_too_large`; a signal larger than the
/// general message limit but within the cap is relayed, while any other
/// command over that limit closes the connection with `1009`.
#[tokio::test]
async fn signals_have_their_own_rate_and_size_limits() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.1.5.1").await;
    let mut mia = w.connect(&w.mia, "10.1.5.2").await;
    let ack = w.join_call(&mut alice, json!({})).await;
    let call_id = str_of(&ack["data"]["call"]["id"]);
    let to = str_of(&ack["data"]["session"]);
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    // Over the general limit (64 KiB in these tests), within the cap.
    let mut big = ice_signal(&call_id, &to);
    big["candidate"]["candidate"] = json!("a".repeat(100 * 1024));
    mia.command("call.signal", big.clone()).await;
    let relayed = alice.next_of("call.signal").await;
    assert_valid(&schema("ws/call-signal-event.json"), &relayed);

    // Over the cap.
    big["candidate"]["candidate"] = json!("a".repeat(130 * 1024));
    let id = mia.command("call.signal", big).await;
    let e = error_for(&mut mia, &id).await;
    assert_eq!(
        (&e["data"]["code"], &e["data"]["status"]),
        (&json!("payload_too_large"), &json!(413))
    );
    assert!(
        alice.silent_for(QUIET).await,
        "an oversized signal is dropped"
    );

    // A burst of 50 in one go always fits; past ~100 they are refused.
    for _ in 0..110 {
        mia.command("call.signal", ice_signal(&call_id, &to)).await;
    }
    let got = mia.events_for(QUIET).await;
    let refusals: Vec<&Value> = got.iter().filter(|e| e["type"] == "error").collect();
    assert!(!refusals.is_empty(), "some signals were refused");
    assert!(refusals.len() <= 60, "{} refused", refusals.len());
    for e in &refusals {
        assert_eq!(e["data"]["code"], "too_many_requests", "{e}");
    }
    let relayed = alice.events_for(QUIET).await;
    assert!(relayed.len() >= 50, "{} relayed", relayed.len());
    assert_eq!(relayed.len() + refusals.len(), 110);

    // Another command over the general limit closes with 1009.
    let filler = "a".repeat(70 * 1024);
    mia.command(
        "call.update",
        json!({"call": call_id, "muted": true, "x": filler}),
    )
    .await;
    match mia.next().await {
        Got::Closed(code, _) => assert_eq!(code, 1009),
        Got::Event(e) => panic!("expected a close, got {e}"),
    }
}

/// Signals keep flowing once the burst is spent: after a pause, batches of
/// 50 are relayed in full. A smoke check of the wiring; the rate itself
/// (§9.9, at least 50 in any one second) is pinned by
/// `ws::conn::tests::the_signal_bucket_allows_fifty_in_every_second_after_its_burst`.
#[tokio::test]
async fn signals_keep_flowing_after_the_burst_is_spent() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.1.7.1").await;
    let mut mia = w.connect(&w.mia, "10.1.7.2").await;
    let ack = w.join_call(&mut alice, json!({})).await;
    let call_id = str_of(&ack["data"]["call"]["id"]);
    let to = str_of(&ack["data"]["session"]);
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    // Spend the burst: some are refused, so the bucket is empty.
    for _ in 0..110 {
        mia.command("call.signal", ice_signal(&call_id, &to)).await;
    }
    let refused = mia.events_for(QUIET).await;
    assert!(
        refused
            .iter()
            .any(|e| e["data"]["code"] == "too_many_requests"),
        "the burst was not spent"
    );
    alice.events_for(QUIET).await;

    for second in 0..2 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        for _ in 0..50 {
            mia.command("call.signal", ice_signal(&call_id, &to)).await;
        }
        let errors = mia.events_for(QUIET).await;
        assert!(errors.is_empty(), "second {second}: refused {errors:?}");
        let relayed = alice.events_for(QUIET).await;
        assert_eq!(relayed.len(), 50, "second {second}");
    }
}
