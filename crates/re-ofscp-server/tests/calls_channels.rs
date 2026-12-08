//! A call as its channel and group carry it (§5.2, §5.5, §9.6, §9.8;
//! decision 0028): the live `call` summary on every channel read,
//! `callLimit` over REST and into the live call's `limits`, and what
//! deleting the channel or its group does to the call. Real WebSockets and
//! a real rhypedb; every response and event validated against the spec's
//! schemas.

mod common;

use axum::http::StatusCode;
use common::calls::{World, participant_event};
use common::groups::call;
use common::{assert_valid, schema};
use serde_json::{Value, json};

/// The users of a `call` summary's (or snapshot's) participants, sorted.
fn users(call: &Value) -> Vec<String> {
    let mut out: Vec<String> = call["participants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["user"].as_str().unwrap().to_owned())
        .collect();
    out.sort();
    out
}

/// The channel list, `GET`, and the answer to a `PATCH` each carry the
/// call's live summary (§9.6), valid against `channel-list.json` and
/// `channel.json`.
#[tokio::test]
async fn every_channel_read_carries_the_live_call() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.5.0.1").await;
    let mut mia = w.connect(&w.mia, "10.5.0.2").await;
    let call_id = w.join_call(&mut alice, json!({})).await["data"]["call"]["id"].clone();
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;
    let mut both = vec![w.alice.actor.clone(), w.mia.actor.clone()];
    both.sort();

    let (s, got) = call(&w.env, Some(&w.max), "GET", &w.path(""), None).await;
    assert_eq!(s, StatusCode::OK, "{got}");
    assert_valid(&schema("channel.json"), &got);
    let summary = got["call"].clone();
    assert_eq!(summary["state"], "active", "{got}");
    assert_eq!(summary["id"], call_id);
    assert_eq!(users(&summary), both);

    let list = format!("/api/groups/{}/channels", w.g);
    let (s, listed) = call(&w.env, Some(&w.max), "GET", &list, None).await;
    assert_eq!(s, StatusCode::OK, "{listed}");
    assert_valid(&schema("channel-list.json"), &listed);
    let entry = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == w.c.as_str())
        .cloned()
        .unwrap();
    assert_eq!(entry["call"], summary);

    let (s, patched) = call(
        &w.env,
        Some(&w.alice),
        "PATCH",
        &w.path(""),
        Some(json!({"topic": "standup"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{patched}");
    assert_valid(&schema("channel.json"), &patched);
    assert_eq!(patched["call"], summary);
}

/// `callLimit` over REST (§9.6): a call channel created with a value that
/// is not a positive integer is refused, a text channel cannot even clear
/// one, and a `PATCH` reaches the live call's `limits.maxParticipants`.
#[tokio::test]
async fn call_limit_over_rest_reaches_the_live_call() {
    let w = World::new().await;
    let channels = format!("/api/groups/{}/channels", w.g);
    for bad in [json!(0), json!(-1), json!(1.5), json!("2"), json!(true)] {
        let body = json!({"type": "call", "name": "bad", "callLimit": bad});
        let (s, p) = call(&w.env, Some(&w.alice), "POST", &channels, Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {p}");
        assert_valid(&schema("problem-details.json"), &p);
    }
    let text = json!({"type": "text", "name": "chat"});
    let (s, t) = call(&w.env, Some(&w.alice), "POST", &channels, Some(text)).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let text_path = format!("{channels}/{}", t["id"].as_str().unwrap());
    let clear = json!({"callLimit": null});
    let (s, p) = call(&w.env, Some(&w.alice), "PATCH", &text_path, Some(clear)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{p}");
    assert_valid(&schema("problem-details.json"), &p);

    let mut alice = w.connect(&w.alice, "10.5.1.1").await;
    w.join_call(&mut alice, json!({})).await;
    assert_eq!(w.snapshot(&w.alice).await["limits"]["maxParticipants"], 8);
    let limit = json!({"callLimit": 3});
    let (s, ch) = call(&w.env, Some(&w.alice), "PATCH", &w.path(""), Some(limit)).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(w.snapshot(&w.max).await["limits"]["maxParticipants"], 3);
    let lift = json!({"callLimit": null});
    let (s, ch) = call(&w.env, Some(&w.alice), "PATCH", &w.path(""), Some(lift)).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(w.snapshot(&w.max).await["limits"]["maxParticipants"], 8);
}

/// Deleting the channel ends each participation `ended` before the call
/// ends (§9.8): every participant hears all the `left` events, then
/// `call.ended`.
#[tokio::test]
async fn deleting_the_channel_ends_participations_before_the_call() {
    let w = World::new().await;
    let (_alice, mut mia, mut max) = w.full_call().await;
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &w.path(""), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    for c in [&mut mia, &mut max] {
        let mut left = Vec::new();
        let ended = loop {
            let e = c.next_of_any(&["call.participant", "call.ended"]).await;
            if e["type"] == "call.ended" {
                break e;
            }
            assert_valid(&schema("ws/call-participant.json"), &e);
            assert_eq!(e["data"]["state"], "left", "{e}");
            assert_eq!(e["data"]["reason"], "ended", "{e}");
            left.push(
                e["data"]["participant"]["user"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        };
        assert_valid(&schema("ws/call-ended.json"), &ended);
        left.sort();
        let mut all = vec![
            w.alice.actor.clone(),
            w.mia.actor.clone(),
            w.max.actor.clone(),
        ];
        all.sort();
        assert_eq!(left, all, "every participation ended before the call");
    }
}

/// Deleting the group ends its calls, `ended` with no `endedBy`: nobody
/// ended the call itself (§5.5, §9.8).
#[tokio::test]
async fn deleting_the_group_ends_its_calls() {
    let w = World::new().await;
    let two = w.call_channel("two").await;
    let mut mia = w.connect(&w.mia, "10.5.2.2").await;
    let mut max = w.connect(&w.max, "10.5.2.3").await;
    let one = w.join_call(&mut mia, json!({})).await["data"]["call"]["id"].clone();
    let other = w.join_call(&mut max, w.join_data_for(&two)).await["data"]["call"]["id"].clone();

    let group = format!("/api/groups/{}", w.g);
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &group, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    for (c, id) in [(&mut mia, one), (&mut max, other)] {
        let ended = c.next_of("call.ended").await;
        assert_valid(&schema("ws/call-ended.json"), &ended);
        assert_eq!(ended["data"]["callId"], id);
        assert_eq!(ended["data"]["reason"], "ended");
        assert!(ended["data"].get("endedBy").is_none(), "{ended}");
    }
    let hub = w.env.state.calls.as_ref().unwrap();
    assert_eq!(hub.book().lock().participation(&w.mia.id()), None);
    assert_eq!(hub.book().lock().participation(&w.max.id()), None);
}
