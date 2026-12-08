//! Moving a participant to another `call` channel (§9.6; decision 0028):
//! the refusals the target and the participant's state give, what the
//! moved connection and the target's subscribers hear, and a move that
//! races an access change (security requirement 5). Real WebSockets and a
//! real rhypedb; every response and event validated against the spec's
//! schemas.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::calls::{QUIET, World, call_def, participant_event, refused};
use common::cloudflare::{KEY_ID, MINT, TOKEN, answer, stand_in};
use common::groups::{call, request};
use common::harness::send;
use common::remote_peer::{RemotePeer, Reply};
use common::{assert_valid, schema};
use serde_json::{Value, json};

fn to(channel: &str) -> Value {
    json!({"channelId": channel})
}

fn str_of(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

/// A target the moderator cannot find in the group is `400`, whether it
/// never existed or was deleted (§9.6).
#[tokio::test]
async fn a_move_to_an_unknown_channel_is_bad_request() {
    let w = World::new().await;
    let gone = w.call_channel("gone").await;
    let path = format!("/api/groups/{}/channels/{gone}", w.g);
    let (s, p) = call(&w.env, Some(&w.alice), "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    let (_alice, mut mia, _max) = w.full_call().await;

    let path = w.participant_path(&w.mia, "/move");
    for target in ["chn_nonesuch", gone.as_str()] {
        let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, Some(to(target))).await;
        refused(s, &p, StatusCode::BAD_REQUEST);
    }
    assert!(mia.silent_for(QUIET).await, "nothing moved");
}

/// A move ignores `callLimit` but not the topology's cap (§9.6): into a
/// call already holding `maxParticipants` it is `409` `call_full`, and
/// nothing changes.
#[tokio::test]
async fn a_move_into_a_full_call_is_call_full() {
    let w = World::new().await;
    let two = w.call_channel("two").await;
    let mut mia = w.connect(&w.mia, "10.4.0.2").await;
    w.join_call(&mut mia, json!({})).await;

    // Eight in `two`, mesh's cap: alice, max and six more members.
    let mut held = Vec::new();
    for who in [&w.alice, &w.max] {
        let mut c = w.connect(who, "10.4.1.1").await;
        let ack = w.join_call(&mut c, w.join_data_for(&two)).await;
        assert_eq!(ack["data"]["call"]["channelId"], two.as_str());
        held.push(c);
    }
    for i in 0..6 {
        let who = w.member(&format!("extra{i}"), "member").await;
        let mut c = w.connect(&who, "10.4.1.2").await;
        w.join_call(&mut c, w.join_data_for(&two)).await;
        held.push(c);
    }

    let path = w.participant_path(&w.mia, "/move");
    let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, Some(to(&two))).await;
    refused(s, &p, StatusCode::CONFLICT);
    assert_eq!(p["errorCode"], "call_full", "{p}");
    assert!(mia.silent_for(QUIET).await, "nothing moved");
    let snap = w.snapshot(&w.alice).await;
    assert_eq!(snap["participants"][0]["user"], w.mia.actor.as_str());
}

/// A suspended participant (its connection dropped, within the grace) has
/// no connection to move: `409` `conflict` (§9.6).
#[tokio::test]
async fn a_suspended_participant_cannot_be_moved() {
    let w = World::new().await;
    let two = w.call_channel("two").await;
    let mut alice = w.connect(&w.alice, "10.4.2.1").await;
    let mut mia = w.connect(&w.mia, "10.4.2.2").await;
    let call_id = str_of(&w.join_call(&mut alice, json!({})).await["data"]["call"]["id"]);
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    drop(mia);
    w.until_bound(&call_id, 1).await;
    let path = w.participant_path(&w.mia, "/move");
    let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, Some(to(&two))).await;
    refused(s, &p, StatusCode::CONFLICT);
    assert_eq!(p["errorCode"], "conflict", "{p}");
    assert_eq!(
        w.snapshot(&w.alice).await["participants"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "still suspended in the source call"
    );
}

/// After a move the moved connection's `call.moved` carries fresh
/// `iceServers` for its new session, the target's subscribers hear the
/// call start, and the target's snapshot holds the participant (§9.6).
#[tokio::test]
async fn a_move_hands_over_ice_servers_and_starts_the_target() {
    let w = World::new().await;
    let two = w.call_channel("two").await;
    let mut watcher = w.watching_channel(&w.max, "10.4.3.9", &two).await;
    let (_alice, mut mia, _max) = w.full_call().await;

    let path = w.participant_path(&w.mia, "/move");
    let (s, p) = call(&w.env, Some(&w.alice), "POST", &path, Some(to(&two))).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_valid(&call_def("CallParticipant"), &p);

    let moved = mia.next_of("call.moved").await;
    assert_valid(&schema("ws/call-moved.json"), &moved);
    let servers = moved["data"]["iceServers"].as_array().unwrap();
    assert!(!servers.is_empty(), "{moved}");
    assert!(
        servers.iter().any(|s| s.get("credential").is_some()),
        "TURN credentials for the new session: {moved}"
    );
    assert_eq!(moved["data"]["session"], p["session"]);

    let started = watcher.next_of("call.started").await;
    assert_valid(&schema("ws/call-started.json"), &started);
    assert_eq!(started["data"]["call"]["channelId"], two.as_str());
    assert_eq!(
        started["data"]["call"]["participants"][0]["session"],
        p["session"]
    );

    let target = format!("/api/groups/{}/channels/{two}/call", w.g);
    let (s, snap) = call(&w.env, Some(&w.max), "GET", &target, None).await;
    assert_eq!(s, StatusCode::OK, "{snap}");
    assert_valid(&schema("call-snapshot-response.json"), &snap);
    assert_eq!(snap["id"], moved["data"]["call"]["id"]);
    let participants = snap["participants"].as_array().unwrap();
    assert_eq!(participants.len(), 1, "{snap}");
    assert_eq!(participants[0]["user"], w.mia.actor.as_str());
}

/// A move reads the participant's access to the target, then awaits the
/// ICE provider, then commits. An access change that lands in between is
/// re-checked by the follower before the participant is in the target, so
/// the move itself asks for a re-check once it commits: the participant
/// leaves the target with `access` at once, not at the next periodic sweep
/// (an hour away here). Cloudflare's stand-in holds the mint open to make
/// the window.
#[tokio::test]
async fn a_move_racing_an_access_change_is_rechecked() {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(201, &answer()));
    let w = World::cloudflare(KEY_ID, TOKEN, stand_in(&peer, |_| {})).await;
    let two = w.call_channel("two").await;
    let mut alice = w.connect(&w.alice, "10.4.4.1").await;
    let mut mia = w.connect(&w.mia, "10.4.4.2").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;
    let mints = peer.hits(MINT);

    peer.set(
        MINT,
        Reply::json(201, &answer()).delayed(Duration::from_millis(1500)),
    );
    let path = w.participant_path(&w.mia, "/move");
    let req = request(Some(&w.alice), "POST", &path, Some(&to(&two)));
    let app = w.env.app.clone();
    let moving = tokio::spawn(async move { send(&app, req).await });

    // The move has read mia's access to `two` once it asks for the mint.
    tokio::time::timeout(Duration::from_secs(5), async {
        while peer.hits(MINT) == mints {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the move never minted");
    // Now members lose `call:join` in `two`.
    let grant = json!({"permissions": {"call:join": ["admin"]}});
    let target = format!("/api/groups/{}/channels/{two}", w.g);
    let (s, ch) = call(&w.env, Some(&w.alice), "PATCH", &target, Some(grant)).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert!(
        !moving.is_finished(),
        "the move committed before the change"
    );

    let (s, p, _, _) = moving.await.unwrap();
    assert_eq!(s, StatusCode::OK, "{p}");
    let moved = mia.next_of("call.moved").await;
    assert_eq!(moved["data"]["call"]["channelId"], two.as_str());
    let left = participant_event(&mut mia).await;
    assert_eq!(left["data"]["state"], "left", "{left}");
    assert_eq!(left["data"]["reason"], "access", "{left}");
    assert_eq!(left["data"]["participant"]["session"], p["session"]);
    let snap = format!("/api/groups/{}/channels/{two}/call", w.g);
    let (_, snap) = call(&w.env, Some(&w.alice), "GET", &snap, None).await;
    assert_eq!(snap, json!({"state": "inactive"}));
}

/// Each move mints the moved session's `iceServers`, so moves draw on the
/// mover's per-actor bucket, the one its joins use: a moderator moving
/// someone back and forth is refused with `too_many_requests` before the
/// ICE provider is asked again (0028, *Rate limits*).
#[tokio::test]
async fn moves_are_rate_limited_before_minting() {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(201, &answer()));
    let w = World::cloudflare(KEY_ID, TOKEN, stand_in(&peer, |_| {})).await;
    let two = w.call_channel("two").await;
    let mut alice = w.connect(&w.alice, "10.4.5.1").await;
    let mut mia = w.connect(&w.mia, "10.4.5.2").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    let mut limited = None;
    for attempt in 0..30 {
        // mia moves to `two` and back, so each move starts where the last
        // one left her.
        let (from, target) = if attempt % 2 == 0 {
            (&w.c, &two)
        } else {
            (&two, &w.c)
        };
        let path = format!(
            "/api/groups/{}/channels/{from}/call/participants/{}/move",
            w.g, w.mia.actor
        );
        let mints = peer.hits(MINT);
        let (s, body) = call(&w.env, Some(&w.alice), "POST", &path, Some(to(target))).await;
        if s == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(body["errorCode"], "too_many_requests", "{body}");
            assert_eq!(peer.hits(MINT), mints, "the refused move minted");
            limited = Some(attempt);
            break;
        }
        assert_eq!(s, StatusCode::OK, "move {attempt}: {body}");
        assert_eq!(peer.hits(MINT), mints + 1, "one mint per move");
    }
    let attempt = limited.expect("moves were never rate-limited");
    assert!(attempt <= 12, "limited only after {attempt} moves");
}
