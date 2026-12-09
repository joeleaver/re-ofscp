//! Who may ring whom (§9.7 *Who may ring*, §6.9; decision 0028, *Direct
//! calls*): a ring is checked as a DM would be. A blocked caller, a
//! declined conversation and `others: refuse` are `dm_refused`, all alike;
//! a caller who could only send a message request is
//! `dm_request_pending`; a `dmId` or `to` that names no local recipient is
//! `not_found`. None of them changes anything or reaches the callee. Then
//! the ring rate limit, and the check run again for every new ring.

mod common;

use axum::http::StatusCode;
use common::calls::{QUIET, error_for};
use common::direct::{Direct, ended, rung, text};
use common::dms::{block_of, consent, dm, dm_of, sent, settings};
use common::groups::Party;
use common::ws::Client;
use serde_json::{Value, json};

/// `caller` rings `callee` (naming `to` when `named`); the refusal's
/// `error` event, validated.
async fn refused_ring(
    d: &Direct,
    client: &mut Client,
    caller: &Party,
    callee: &Party,
    named: bool,
) -> Value {
    let mut data = json!({"dmId": dm(caller, callee), "muted": false});
    if named {
        data["to"] = json!(callee.actor);
    }
    let id = client.command("call.join", data).await;
    let e = error_for(client, &id).await;
    assert!(
        d.env
            .state
            .calls
            .as_ref()
            .unwrap()
            .book()
            .lock()
            .participation(&caller.id())
            .is_none(),
        "a refused ring joins nothing"
    );
    e
}

/// The callee hears nothing, and no call is there to see.
async fn untouched(d: &Direct, alice: &mut Client, caller: &Party) {
    assert!(alice.silent_for(QUIET).await, "the callee hears nothing");
    let (s, _) = d.snapshot(Some(&d.alice), &dm(caller, &d.alice)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// A block, a conversation the callee declined, and `others: refuse` are
/// each `dm_refused`, with the same error whichever caused it (§6.8 *What
/// the blocked actor can observe*), and the callee is never rung.
#[tokio::test]
async fn refused_callers_cannot_ring_and_cannot_tell_why() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.8.0.1").await;

    block_of(&d.env, &d.alice, &d.bob).await;
    let mut bob = d.connect(&d.bob, "10.8.0.2").await;
    let blocked = refused_ring(&d, &mut bob, &d.bob, &d.alice, true).await;
    untouched(&d, &mut alice, &d.bob).await;

    // Eve's conversation, which alice declined.
    settings(&d.env, &d.alice, "contacts", "requests").await;
    sent(&d.env, &d.eve, &d.alice, "e1", "hi").await;
    let (s, b) = consent(&d.env, &d.alice, &dm(&d.alice, &d.eve), "decline").await;
    assert!(s.is_success(), "{b}");
    let mut eve = d.connect(&d.eve, "10.8.0.3").await;
    let declined = refused_ring(&d, &mut eve, &d.eve, &d.alice, true).await;
    let _ = alice.events_for(QUIET).await; // the DM's own events
    untouched(&d, &mut alice, &d.eve).await;

    // Carol, under `others: refuse`, ringing without `to`: she has never
    // written to alice, and the `dmId` alone finds her (§9.7), as for a DM.
    settings(&d.env, &d.alice, "contacts", "refuse").await;
    let mut carol = d.connect(&d.carol, "10.8.0.4").await;
    let others = refused_ring(&d, &mut carol, &d.carol, &d.alice, false).await;
    untouched(&d, &mut alice, &d.carol).await;

    for e in [&blocked, &declined, &others] {
        assert_eq!(e["data"]["code"], "dm_refused", "{e}");
        assert_eq!(e["data"], blocked["data"], "every refusal is alike");
    }
}

/// A caller who could only send a message request is
/// `dm_request_pending`, and the request is not delivered as a ring.
#[tokio::test]
async fn a_caller_who_could_only_request_is_pending() {
    let d = Direct::new().await;
    settings(&d.env, &d.alice, "contacts", "requests").await;
    let mut alice = d.connect(&d.alice, "10.8.1.1").await;
    let mut bob = d.connect(&d.bob, "10.8.1.2").await;
    let e = refused_ring(&d, &mut bob, &d.bob, &d.alice, true).await;
    assert_eq!(e["data"]["code"], "dm_request_pending", "{e}");
    untouched(&d, &mut alice, &d.bob).await;

    // Once alice accepts the conversation, bob may ring.
    sent(&d.env, &d.bob, &d.alice, "b1", "hi").await;
    let (s, b) = consent(&d.env, &d.alice, &dm(&d.alice, &d.bob), "accept").await;
    assert!(s.is_success(), "{b}");
    d.ring(&mut bob, &d.bob, &d.alice).await;
    rung(&mut alice).await;
}

/// A `dmId` or `to` that names no local recipient is `not_found`: `to`
/// naming someone else, the caller itself, or a conversation with nobody
/// local in it.
#[tokio::test]
async fn a_ring_to_no_local_recipient_is_not_found() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.8.2.1").await;
    let mut bob = d.connect(&d.bob, "10.8.2.2").await;
    let ba = dm(&d.bob, &d.alice);
    let nobody = dm_of(&d.bob.actor, "zed@providera.com");
    let remote = dm_of(&d.bob.actor, "dan@b.example");
    for data in [
        json!({"dmId": ba, "to": d.eve.actor}),
        json!({"dmId": dm(&d.bob, &d.bob), "to": d.bob.actor}),
        json!({"dmId": nobody}),
        json!({"dmId": remote, "to": "dan@b.example"}),
    ] {
        let id = bob.command("call.join", data.clone()).await;
        let e = error_for(&mut bob, &id).await;
        assert_eq!(e["data"]["code"], "not_found", "{data}: {e}");
    }
    untouched(&d, &mut alice, &d.bob).await;
}

/// A caller gets five rings at once; the sixth is `too_many_requests` and
/// rings no one, while another caller still rings.
#[tokio::test]
async fn rings_are_rate_limited_per_caller() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.8.3.1").await;
    let mut bob = d.connect(&d.bob, "10.8.3.2").await;
    settings(&d.env, &d.alice, "authenticated", "refuse").await;
    for _ in 0..5 {
        let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
        rung(&mut alice).await;
        bob.command("call.leave", json!({"call": call_id})).await;
        ended(&mut alice).await;
        // Each cancelled ring is a missed call (§10.1).
        let n = alice.next_of("notification.created").await;
        assert_eq!(n["data"]["notification"]["type"], "missedCall", "{n}");
    }
    let e = refused_ring(&d, &mut bob, &d.bob, &d.alice, true).await;
    assert_eq!(e["data"]["code"], "too_many_requests", "{e}");
    untouched(&d, &mut alice, &d.bob).await;

    // The limit is the caller's: eve still rings. (The refill, one every
    // ten seconds, is `calls::limits`' unit test, on tokio's clock.)
    let mut eve = d.connect(&d.eve, "10.8.3.3").await;
    d.ring(&mut eve, &d.eve, &d.alice).await;
    rung(&mut alice).await;
}

/// A block while the call rings does not end it (§9.7), but every new
/// ring is checked again: once that call ends, the blocked caller cannot
/// ring.
#[tokio::test]
async fn a_block_mid_ring_holds_the_call_but_stops_the_next() {
    let d = Direct::new().await;
    let mut alice = d.connect(&d.alice, "10.8.4.1").await;
    let mut bob = d.connect(&d.bob, "10.8.4.2").await;
    let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    rung(&mut alice).await;
    block_of(&d.env, &d.alice, &d.bob).await;
    let got = bob.events_for(QUIET).await;
    assert!(got.iter().all(|e| e["type"] != "call.ended"), "{got:?}");
    let (s, snap) = d.snapshot(Some(&d.bob), &dm(&d.bob, &d.alice)).await;
    assert_eq!(s, StatusCode::OK, "{snap}");

    bob.command("call.leave", json!({"call": call_id})).await;
    ended(&mut alice).await;
    let e = refused_ring(&d, &mut bob, &d.bob, &d.alice, true).await;
    assert_eq!(e["data"]["code"], "dm_refused", "{e}");
    untouched(&d, &mut alice, &d.bob).await;
}
