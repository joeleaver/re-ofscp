//! One actor's participation across calls and connections (§9.3 *One call
//! at a time* and *Reconnecting*, §9.9; decision 0028): switching to
//! another call, a second device swapping in place, a resumed session
//! still reached by signals, and the per-actor bucket shared by an actor's
//! connections. Real WebSockets and a real rhypedb; every event validated
//! against the spec's schemas.

mod common;

use common::calls::{World, error_for, ice_signal, participant_event};
use common::{assert_valid, schema};
use serde_json::{Value, json};

fn str_of(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

/// Joining another call leaves the first as if by `call.leave`, which its
/// remaining peers hear as `left` with `switched` (§9.3).
#[tokio::test]
async fn switching_calls_tells_the_old_calls_peers() {
    let w = World::new().await;
    let two = w.call_channel("two").await;
    let mut alice = w.connect(&w.alice, "10.7.0.1").await;
    let mut mia = w.connect(&w.mia, "10.7.0.2").await;
    let first = w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    let second = w.join_call(&mut alice, w.join_data_for(&two)).await;
    assert_ne!(second["data"]["call"]["id"], first["data"]["call"]["id"]);
    let left = participant_event(&mut mia).await;
    assert_eq!(left["data"]["state"], "left");
    assert_eq!(left["data"]["reason"], "switched");
    assert_eq!(left["data"]["participant"]["user"], w.alice.actor.as_str());
    assert_eq!(
        left["data"]["participant"]["session"],
        first["data"]["session"]
    );
    let snap = w.snapshot(&w.mia).await;
    let users: Vec<&str> = snap["participants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["user"].as_str().unwrap())
        .collect();
    assert_eq!(users, [w.mia.actor.as_str()]);
}

/// Joining the same call from a second connection swaps the participation
/// onto it in place: the peers hear the old session leave (`switched`) and
/// the new one join, the call still holds one participation for the actor,
/// and the old connection is no longer in the call (§9.3).
#[tokio::test]
async fn a_second_device_swaps_in_place() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.7.1.1").await;
    let mut phone = w.connect(&w.mia, "10.7.1.2").await;
    let call_id = str_of(&w.join_call(&mut alice, json!({})).await["data"]["call"]["id"]);
    let old = w.join_call(&mut phone, json!({})).await;
    participant_event(&mut alice).await;

    let mut laptop = w.connect(&w.mia, "10.7.1.3").await;
    let new = w.join_call(&mut laptop, json!({})).await;
    assert_eq!(new["data"]["call"]["id"], call_id.as_str());
    assert_ne!(new["data"]["session"], old["data"]["session"]);
    let left = participant_event(&mut alice).await;
    assert_eq!(left["data"]["state"], "left");
    assert_eq!(left["data"]["reason"], "switched");
    assert_eq!(
        left["data"]["participant"]["session"],
        old["data"]["session"]
    );
    let joined = participant_event(&mut alice).await;
    assert_eq!(joined["data"]["state"], "joined");
    assert_eq!(
        joined["data"]["participant"]["session"],
        new["data"]["session"]
    );
    let snap = w.snapshot(&w.alice).await;
    let mias: Vec<&Value> = snap["participants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["user"] == w.mia.actor.as_str())
        .collect();
    assert_eq!(mias.len(), 1, "{snap}");
    assert_eq!(mias[0]["session"], new["data"]["session"]);

    let mute = json!({"call": call_id, "muted": true});
    let id = phone.command("call.update", mute.clone()).await;
    let e = error_for(&mut phone, &id).await;
    assert_eq!(e["data"]["code"], "not_found", "{e}");
    let id = laptop.command("call.update", mute).await;
    let ack = laptop.next_of("call.updated").await;
    assert_eq!(ack["correlationId"], id);
    assert_eq!(ack["data"]["participant"]["muted"], true);
}

/// A session resumed on a new connection is the one signals reach: a
/// peer's `call.signal` to it arrives on the new connection (§9.3).
#[tokio::test]
async fn a_resumed_session_receives_signals() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.7.2.1").await;
    let mut mia = w.connect(&w.mia, "10.7.2.2").await;
    let ack = w.join_call(&mut alice, json!({})).await;
    let call_id = str_of(&ack["data"]["call"]["id"]);
    let alice_session = str_of(&ack["data"]["session"]);
    let session = str_of(&w.join_call(&mut mia, json!({})).await["data"]["session"]);
    participant_event(&mut alice).await;

    drop(mia);
    w.until_bound(&call_id, 1).await;
    let mut back = w.connect(&w.mia, "10.7.2.3").await;
    let resumed = w.join_call(&mut back, json!({"resume": session})).await;
    assert_eq!(resumed["data"]["session"], session.as_str());
    participant_event(&mut alice).await;

    alice
        .command("call.signal", ice_signal(&call_id, &session))
        .await;
    let signal = back.next_of("call.signal").await;
    assert_valid(&schema("ws/call-signal-event.json"), &signal);
    assert_eq!(signal["data"]["from"], alice_session.as_str());
    assert_eq!(signal["data"]["fromUser"], w.alice.actor.as_str());
}

/// The join, update and decline bucket is the actor's, not the
/// connection's (§9.9; 0028, *Limits*): once one of mia's connections
/// spends it, a join from her other connection is `too_many_requests`.
#[tokio::test]
async fn an_actors_connections_share_the_join_bucket() {
    let w = World::new().await;
    let mut one = w.connect(&w.mia, "10.7.3.1").await;
    let mut other = w.connect(&w.mia, "10.7.3.2").await;
    let call_id = str_of(&w.join_call(&mut one, json!({})).await["data"]["call"]["id"]);
    // The bucket refills on the real clock, so a slow runner may let the
    // join through; then spend it again. What matters is that a join from
    // the other connection is refused once the first has spent it.
    for attempt in 0.. {
        assert!(attempt < 5, "the other connection was never refused");
        let mut spent = false;
        for i in 0..12 {
            let update = json!({"call": call_id, "muted": i % 2 == 0});
            let id = one.command("call.update", update).await;
            let e = one.next_of_any(&["call.updated", "error"]).await;
            assert_eq!(e["correlationId"], id);
            if e["type"] == "error" {
                assert_eq!(e["data"]["code"], "too_many_requests", "{e}");
                spent = true;
                break;
            }
        }
        assert!(spent, "the bucket ran out");

        let id = other.command("call.join", w.join_data(json!({}))).await;
        let reply = other.next_of_any(&["call.joined", "error"]).await;
        assert_eq!(reply["correlationId"], id);
        if reply["type"] == "error" {
            assert_valid(&schema("ws/error.json"), &reply);
            assert_eq!(reply["data"]["code"], "too_many_requests", "{reply}");
            break;
        }
        // A refilled token let the join through, swapping the
        // participation onto `other`: spend from there next time.
        std::mem::swap(&mut one, &mut other);
    }
}
