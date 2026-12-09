//! Direct calls (§9.7; decision 0028, *Direct calls*): a ring and how it
//! ends (answered, declined, missed, cancelled), the `call.ring` a
//! connection gets when it authenticates mid-ring, a caller on another
//! provider, and the snapshot route. Real WebSockets and a real rhypedb;
//! every event validated against the spec's schemas.

mod common;

use axum::http::StatusCode;
use common::calls::{QUIET, participant_event};
use common::direct::{Direct, RING, ended, rung, text};
use common::dms::dm;
use common::{assert_valid, schema};
use serde_json::json;

/// A ring reaches every connection of the callee as `call.ring`, the
/// callee answers by joining, and the call is `active` with both in it.
/// The caller's own connection gets no `call.ring`.
#[tokio::test]
async fn a_ring_is_delivered_and_answered() {
    let d = Direct::new().await;
    let mut alice1 = d.connect(&d.alice, "10.7.0.1").await;
    let mut alice2 = d.connect(&d.alice, "10.7.0.2").await;
    let mut bob = d.connect(&d.bob, "10.7.0.3").await;
    let ack = d.ring(&mut bob, &d.bob, &d.alice).await;
    let call = &ack["data"]["call"];
    assert_eq!(call["state"], "ringing", "{ack}");
    assert_eq!(call["dmId"], dm(&d.bob, &d.alice), "{ack}");
    let call_id = text(&call["id"]);
    for c in [&mut alice1, &mut alice2] {
        let ring = rung(c).await;
        assert_eq!(ring["id"], call_id.as_str());
        assert_eq!(ring["state"], "ringing");
    }

    let id = alice1
        .command(
            "call.join",
            json!({"dmId": dm(&d.alice, &d.bob), "muted": false}),
        )
        .await;
    let answered = alice1.next_of("call.joined").await;
    assert_eq!(answered["correlationId"], id, "{answered}");
    assert_valid(&schema("ws/call-joined.json"), &answered);
    assert_eq!(answered["data"]["call"]["id"], call_id.as_str());
    assert_eq!(answered["data"]["call"]["state"], "active", "{answered}");
    let joined = participant_event(&mut bob).await;
    assert_eq!(joined["data"]["state"], "joined", "{joined}");
    assert_eq!(joined["data"]["participant"]["user"], d.alice.actor);

    let events = bob.events_for(QUIET).await;
    assert!(
        events.iter().all(|e| e["type"] != "call.ring"),
        "{events:?}"
    );
    let (s, snap) = d.snapshot(Some(&d.bob), &dm(&d.bob, &d.alice)).await;
    assert_eq!(s, StatusCode::OK, "{snap}");
    assert_eq!(snap["state"], "active", "{snap}");
}

/// `call.decline` from any of the callee's connections ends the ring
/// `declined`, ended by the callee, for both parties (§9.7, §9.8).
#[tokio::test]
async fn a_declined_ring_ends_for_both() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.7.1.1").await;
    let mut bob = d.connect(&d.bob, "10.7.1.2").await;
    let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    rung(&mut alice).await;

    // Only the callee may decline: the caller's decline is `not_found`.
    let id = bob.command("call.decline", json!({"call": call_id})).await;
    let e = common::calls::error_for(&mut bob, &id).await;
    assert_eq!(e["data"]["code"], "not_found", "{e}");

    // The call ends for both, and then the decline is acknowledged.
    let id = alice
        .command("call.decline", json!({"call": call_id}))
        .await;
    for c in [&mut alice, &mut bob] {
        let e = ended(c).await;
        assert_eq!(e["data"]["reason"], "declined", "{e}");
        assert_eq!(e["data"]["endedBy"], d.alice.actor, "{e}");
    }
    let declined = alice.next_of("call.declined").await;
    assert_valid(&schema("ws/call-declined.json"), &declined);
    assert_eq!(declined["correlationId"], id);
    assert_eq!(declined["data"]["call"], call_id.as_str());
    let (s, _) = d.snapshot(Some(&d.bob), &dm(&d.bob, &d.alice)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A ring nobody answers ends `missed` once it has rung its time (the
/// provider's ring, shortened by the test seam), and not before.
#[tokio::test]
async fn an_unanswered_ring_is_missed() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.7.2.1").await;
    let mut bob = d.connect(&d.bob, "10.7.2.2").await;
    d.ring(&mut bob, &d.bob, &d.alice).await;
    rung(&mut alice).await;
    let early = bob.events_for(RING / 2).await;
    assert!(early.iter().all(|e| e["type"] != "call.ended"), "{early:?}");
    for c in [&mut bob, &mut alice] {
        let e = ended(c).await;
        assert_eq!(e["data"]["reason"], "missed", "{e}");
        assert!(e["data"].get("endedBy").is_none(), "{e}");
    }
}

/// The caller leaving while it rings cancels it (§9.7).
#[tokio::test]
async fn a_caller_leaving_cancels_the_ring() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.7.3.1").await;
    let mut bob = d.connect(&d.bob, "10.7.3.2").await;
    let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    rung(&mut alice).await;
    bob.command("call.leave", json!({"call": call_id})).await;
    let e = ended(&mut alice).await;
    assert_eq!(e["data"]["reason"], "cancelled", "{e}");
    // The call is gone: a late answer starts nothing.
    let id = alice
        .command("call.decline", json!({"call": call_id}))
        .await;
    let e = common::calls::error_for(&mut alice, &id).await;
    assert_eq!(e["data"]["code"], "not_found", "{e}");
}

/// A connection that authenticates while the call rings gets `call.ring`
/// once, right after `authenticated`; one that authenticates after the
/// ring ended gets none.
#[tokio::test]
async fn a_connection_authenticating_mid_ring_is_rung_once() {
    let d = Direct::new().await;
    let mut bob = d.connect(&d.bob, "10.7.4.1").await;
    let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);

    let mut late = d.connect(&d.alice, "10.7.4.2").await;
    let first = late.event().await;
    assert_eq!(first["type"], "call.ring", "{first}");
    assert_valid(&schema("ws/call-ring.json"), &first);
    assert_eq!(first["data"]["call"]["id"], call_id.as_str());
    let rest = late.events_for(QUIET).await;
    assert!(rest.iter().all(|e| e["type"] != "call.ring"), "{rest:?}");

    bob.command("call.leave", json!({"call": call_id})).await;
    ended(&mut late).await;
    let mut after = d.connect(&d.alice, "10.7.4.3").await;
    let got = after.events_for(QUIET).await;
    assert!(got.iter().all(|e| e["type"] != "call.ring"), "{got:?}");
}

/// A caller on another provider connects to the callee's provider and
/// rings there (§9.7 *Host*): the ring is checked and delivered as for a
/// local caller, naming the remote actor in full.
#[tokio::test]
async fn a_remote_caller_rings_on_the_callees_provider() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.7.5.1").await;
    let mut carol = d.connect(&d.carol, "10.7.5.2").await;
    let ack = d.ring(&mut carol, &d.carol, &d.alice).await;
    assert_eq!(ack["data"]["call"]["dmId"], dm(&d.carol, &d.alice));
    let ring = rung(&mut alice).await;
    let users: Vec<_> = ring["participants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["user"].clone())
        .collect();
    assert_eq!(users, vec![json!(d.carol.actor)], "{ring}");
}

/// `GET /api/dms/{dmId}/call` answers the call to its two parties only:
/// a stranger, a conversation with no call and a malformed id are all
/// `404`, and an unsigned request is `401` (§9.2).
#[tokio::test]
async fn the_snapshot_answers_the_parties_only() {
    let d = Direct::new().await;
    let mut bob = d.connect(&d.bob, "10.7.6.1").await;
    let ack = d.ring(&mut bob, &d.bob, &d.alice).await;
    let ba = dm(&d.bob, &d.alice);
    for who in [&d.bob, &d.alice] {
        let (s, snap) = d.snapshot(Some(who), &ba).await;
        assert_eq!(s, StatusCode::OK, "{snap}");
        assert_eq!(snap["id"], ack["data"]["call"]["id"], "{snap}");
    }
    let stranger = d.snapshot(Some(&d.eve), &ba).await;
    let none = d.snapshot(Some(&d.bob), &dm(&d.bob, &d.eve)).await;
    let bad = d.snapshot(Some(&d.bob), "dm_nope").await;
    for (s, p) in [&stranger, &none, &bad] {
        assert_eq!(*s, StatusCode::NOT_FOUND, "{p}");
        assert_valid(&schema("problem-details.json"), p);
    }
    // The stranger's 404 is the same as for a conversation with no call.
    assert_eq!(stranger.1["detail"], none.1["detail"]);
    let (s, _) = d.snapshot(None, &ba).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
