//! A direct call's pushes and missed calls (§9.7, §10.1, §10.3; decision
//! 0028, *Direct calls*, stage 5b): the ring push reaches each of the
//! callee's devices with no live connection, the ring-ended push stops
//! each device that got it whatever ended the ring, and a ring that ends
//! `missed` or `cancelled` leaves a `missedCall` entry and its push.
//! Real WebSockets, a real rhypedb and a push service; every push and
//! feed answer validated against the spec's schemas.

mod common;

use common::direct::{ended, rung, text};
use common::direct_push::{DirectPush, ended_push, kinds, missed_push, ring_push};
use common::dms::dm;
use common::{assert_valid, schema};
use serde_json::{Value, json};

/// The ring and ring-ended pushes `got`, then the rest sorted by type: the
/// missed-call push takes another lane than the ring-ended one, so the two
/// may arrive in either order.
fn in_order(mut got: Vec<Value>) -> Vec<Value> {
    if got.len() > 1 {
        got[1..].sort_by_key(|p| p["data"]["type"].as_str().unwrap().to_owned());
    }
    got
}

/// A ring pushes the callee's phone, not the desktop she is connected on
/// (it gets `call.ring`), nor anyone else; answering on the desktop sends
/// the phone the ring-ended push, and leaves no missed call.
#[tokio::test]
async fn a_ring_pushes_only_devices_with_no_live_connection() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone_key = p.device(&d.alice).await;
    let phone = p.browser(&phone_key, "/sub/alice-phone").await;
    let desktop = p.browser(&d.alice, "/sub/alice-desktop").await;
    let bobs = p.browser(&d.bob, "/sub/bob").await;
    let mut alice = d.connect(&d.alice, "10.8.0.1").await;
    let mut bob = d.connect(&d.bob, "10.8.0.2").await;
    let call = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    let ab = dm(&d.alice, &d.bob);
    rung(&mut alice).await;
    p.flush().await;
    let ring = ring_push("bob", &call, &ab);
    assert_eq!(phone.payloads(&p.peer), std::slice::from_ref(&ring));
    let sent = &phone.received(&p.peer)[0];
    assert_eq!(sent.headers["urgency"], "high");
    // No longer than the ring (0.8 s here; at least a second).
    assert_eq!(sent.headers["ttl"], "1");
    assert!(desktop.received(&p.peer).is_empty());
    assert!(bobs.received(&p.peer).is_empty());

    alice
        .command("call.join", json!({"dmId": ab, "muted": false}))
        .await;
    alice.next_of("call.joined").await;
    p.flush().await;
    let answered = ended_push("bob", &call, &ab, "answered", "Answered on another device");
    assert_eq!(phone.payloads(&p.peer), [ring, answered]);
    assert!(desktop.received(&p.peer).is_empty());
    assert!(bobs.received(&p.peer).is_empty());
    assert!(p.missed_calls(&d.alice).await.is_empty());
}

/// An unanswered ring pushes every device of the callee, stops each with
/// the ring-ended push, and leaves one `missedCall` entry, pushed too.
#[tokio::test]
async fn a_missed_ring_stops_every_device_and_leaves_a_missed_call() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone_key = p.device(&d.alice).await;
    let phones = [
        p.browser(&d.alice, "/sub/alice-1").await,
        p.browser(&phone_key, "/sub/alice-2").await,
    ];
    let mut bob = d.connect(&d.bob, "10.8.1.1").await;
    let call = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    let ab = dm(&d.alice, &d.bob);
    let e = ended(&mut bob).await;
    assert_eq!(e["data"]["reason"], "missed", "{e}");
    p.flush().await;
    let want = [
        ring_push("bob", &call, &ab),
        ended_push("bob", &call, &ab, "missed", "Not answered"),
        missed_push("bob", &call, &ab),
    ];
    for phone in &phones {
        assert_eq!(in_order(phone.payloads(&p.peer)), want);
    }

    let missed = p.missed_calls(&d.alice).await;
    assert_eq!(missed.len(), 1, "{missed:?}");
    let entry = &missed[0];
    assert_eq!(entry["type"], "missedCall");
    assert_eq!(entry["callId"], call.as_str());
    assert_eq!(entry["dmId"], ab.as_str());
    assert_eq!(entry["author"], d.bob.actor);
    assert_eq!(entry["video"], true);
    assert!(entry.get("sourceMessageId").is_none(), "{entry}");
    assert_valid(&schema("notification.json"), entry);
    assert_eq!(p.missed_count(&d.alice).await, 1);
    // The caller is told nothing of it.
    assert!(p.missed_calls(&d.bob).await.is_empty());
}

/// A caller on another provider who hangs up while it rings cancels it:
/// the callee's devices stop, and the missed call names the caller in
/// full.
#[tokio::test]
async fn a_cancelled_ring_is_a_missed_call_naming_a_remote_caller_in_full() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    let mut carol = d.connect(&d.carol, "10.8.2.1").await;
    let call = text(&d.ring(&mut carol, &d.carol, &d.alice).await["data"]["call"]["id"]);
    let ac = dm(&d.alice, &d.carol);
    p.flush().await;
    carol.command("call.leave", json!({"call": call})).await;
    let e = ended(&mut carol).await;
    assert_eq!(e["data"]["reason"], "cancelled", "{e}");
    p.flush().await;
    let who = "carol@b.example";
    assert_eq!(
        in_order(phone.payloads(&p.peer)),
        [
            ring_push(who, &call, &ac),
            ended_push(who, &call, &ac, "cancelled", "Cancelled by the caller"),
            missed_push(who, &call, &ac),
        ]
    );
    let missed = p.missed_calls(&d.alice).await;
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert_eq!(missed[0]["author"], d.carol.actor);
    assert_eq!(missed[0]["dmId"], ac.as_str());
}

/// A declined ring stops the other devices and is no missed call.
#[tokio::test]
async fn a_declined_ring_is_not_a_missed_call() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone_key = p.device(&d.alice).await;
    let phone = p.browser(&phone_key, "/sub/alice-phone").await;
    let mut alice = d.connect(&d.alice, "10.8.3.1").await;
    let mut bob = d.connect(&d.bob, "10.8.3.2").await;
    let call = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    let ab = dm(&d.alice, &d.bob);
    rung(&mut alice).await;
    p.flush().await;
    alice.command("call.decline", json!({"call": call})).await;
    ended(&mut alice).await;
    p.flush().await;
    assert_eq!(
        phone.payloads(&p.peer),
        [
            ring_push("bob", &call, &ab),
            ended_push("bob", &call, &ab, "declined", "Declined"),
        ]
    );
    assert!(p.missed_calls(&d.alice).await.is_empty());
    assert_eq!(p.missed_count(&d.alice).await, 0);
}

/// A ring missed while the callee is connected on her desktop: the entry
/// is made and announced there with `notification.created`, and the
/// missed-call push is not sent (she has a live connection, §10.3); her
/// phone was rung and is stopped.
#[tokio::test]
async fn a_missed_call_while_connected_is_announced_not_pushed() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone_key = p.device(&d.alice).await;
    let phone = p.browser(&phone_key, "/sub/alice-phone").await;
    let mut alice = d.connect(&d.alice, "10.8.4.1").await;
    let mut bob = d.connect(&d.bob, "10.8.4.2").await;
    let call = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    let ab = dm(&d.alice, &d.bob);
    rung(&mut alice).await;
    ended(&mut alice).await;
    let created = alice.next_of("notification.created").await;
    assert_valid(&schema("ws/notification-created.json"), &created);
    let n = &created["data"]["notification"];
    assert_eq!(n["type"], "missedCall", "{created}");
    assert_eq!(n["callId"], call.as_str());
    assert_eq!(n["dmId"], ab.as_str());
    p.flush().await;
    assert_eq!(
        kinds(&phone.payloads(&p.peer)),
        ["call", "callEnded"],
        "no missed-call push to a connected user"
    );
    let missed = p.missed_calls(&d.alice).await;
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0]["id"], n["id"]);
}

/// The callee connecting while the missed-call push waits in the queue:
/// the push is checked again when it is sent, and not sent (§10.3).
#[tokio::test]
async fn a_queued_missed_call_push_is_dropped_once_she_connects() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    let mut bob = d.connect(&d.bob, "10.8.5.1").await;
    d.ring(&mut bob, &d.bob, &d.alice).await;
    p.flush().await;
    let held = d.env.state.push.as_ref().unwrap().hold();
    ended(&mut bob).await;
    d.env.state.calls.as_ref().unwrap().flush_notices().await;
    let _alice = d.connect(&d.alice, "10.8.5.2").await;
    drop(held);
    p.flush().await;
    assert_eq!(kinds(&phone.payloads(&p.peer)), ["call", "callEnded"]);
    assert_eq!(p.missed_calls(&d.alice).await.len(), 1);
}
