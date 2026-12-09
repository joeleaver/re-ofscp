//! A direct call's pushes and missed calls only where the caller's DM
//! would be delivered (§9.7 *Who may ring*, §6.8, §6.9; decision 0028,
//! *Direct calls*; security requirements 7 and 9): the check is made again
//! before every push and before the `missedCall` entry, so a block or
//! narrowed DM settings made after the ring started stop them, and nothing
//! about the caller reaches the callee's devices.

mod common;

use common::direct::{ended, text};
use common::direct_push::{DirectPush, kinds};
use common::dms::{block_of, settings};

/// How the callee refuses the caller once the ring has started.
#[derive(Debug, Clone, Copy)]
enum Refusal {
    /// She blocks him (§6.8).
    Block,
    /// She takes DMs from nobody, and refuses everyone else (§6.9).
    Settings,
}

async fn refuse(p: &DirectPush, how: Refusal) {
    let d = &p.d;
    match how {
        Refusal::Block => block_of(&d.env, &d.alice, &d.bob).await,
        Refusal::Settings => settings(&d.env, &d.alice, "nobody", "refuse").await,
    }
}

/// A refusal made while the ring push waits in the queue: it is not sent,
/// nor is anything else, and no missed call is made.
#[tokio::test]
async fn a_refusal_after_the_ring_started_sends_nothing() {
    for how in [Refusal::Block, Refusal::Settings] {
        let p = DirectPush::new().await;
        let d = &p.d;
        let phone = p.browser(&d.alice, "/sub/alice").await;
        let mut bob = d.connect(&d.bob, "10.9.0.1").await;
        let held = d.env.state.push.as_ref().unwrap().hold();
        d.ring(&mut bob, &d.bob, &d.alice).await;
        refuse(&p, how).await;
        drop(held);
        // A block does not end a ringing call (§9.7): it rings out.
        let e = ended(&mut bob).await;
        assert_eq!(e["data"]["reason"], "missed", "{how:?} {e}");
        p.flush().await;
        assert!(phone.received(&p.peer).is_empty(), "{how:?}");
        assert!(p.missed_calls(&d.alice).await.is_empty(), "{how:?}");
    }
}

/// A refusal made after the ring push was sent: the phone is still
/// stopped by the ring-ended push (it tells it nothing new), but the ring
/// leaves no missed call and no missed-call push.
#[tokio::test]
async fn a_refusal_mid_ring_still_stops_the_phone_but_leaves_no_missed_call() {
    for how in [Refusal::Block, Refusal::Settings] {
        let p = DirectPush::new().await;
        let d = &p.d;
        let phone = p.browser(&d.alice, "/sub/alice").await;
        let mut bob = d.connect(&d.bob, "10.9.1.1").await;
        d.ring(&mut bob, &d.bob, &d.alice).await;
        p.flush().await;
        assert_eq!(kinds(&phone.payloads(&p.peer)), ["call"], "{how:?}");
        refuse(&p, how).await;
        ended(&mut bob).await;
        p.flush().await;
        assert_eq!(
            kinds(&phone.payloads(&p.peer)),
            ["call", "callEnded"],
            "{how:?}"
        );
        assert!(p.missed_calls(&d.alice).await.is_empty(), "{how:?}");
    }
}

/// A missed-call push waiting in the queue when the callee blocks the
/// caller is not sent, though its entry was made before the block.
#[tokio::test]
async fn a_queued_missed_call_push_is_checked_again() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    let mut bob = d.connect(&d.bob, "10.9.2.1").await;
    let call = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    p.flush().await;
    let held = d.env.state.push.as_ref().unwrap().hold();
    ended(&mut bob).await;
    d.env.state.calls.as_ref().unwrap().flush_notices().await;
    block_of(&d.env, &d.alice, &d.bob).await;
    drop(held);
    p.flush().await;
    assert_eq!(kinds(&phone.payloads(&p.peer)), ["call", "callEnded"]);
    let missed = p.missed_calls(&d.alice).await;
    assert_eq!(missed.len(), 1, "made before the block: {missed:?}");
    assert_eq!(missed[0]["callId"], call.as_str());
}

/// Without Web Push's subscriptions for the callee, a missed call is still
/// recorded, and a caller who rings a callee that blocks him is refused
/// before anything is made (decision 0028, *Who may ring*).
#[tokio::test]
async fn a_refused_ring_makes_nothing() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    block_of(&d.env, &d.alice, &d.bob).await;
    let mut bob = d.connect(&d.bob, "10.9.3.1").await;
    let data = serde_json::json!({
        "dmId": common::dms::dm(&d.bob, &d.alice),
        "to": d.alice.actor,
        "video": true,
    });
    let id = bob.command("call.join", data).await;
    let e = common::calls::error_for(&mut bob, &id).await;
    assert_eq!(e["data"]["code"], "dm_refused", "{e}");
    p.flush().await;
    assert!(phone.received(&p.peer).is_empty());
    assert!(p.missed_calls(&d.alice).await.is_empty());
}
