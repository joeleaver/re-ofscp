//! A direct call's pushes and the push pace (decision 0028, **Pushes and
//! missed calls**; 0024, *Queueing*): the ring-ended push spends no rate
//! and waits out no rest, so a phone that rang always stops, and a ring
//! push whose user rests is sent when the rest ends while its ring still
//! rings, rather than dropped; and, read again when its time comes, not
//! sent if the ring ended or the callee blocked the caller meanwhile.

mod common;

use std::time::Duration;

use common::direct::{ended, text};
use common::direct_push::{DirectPush, kinds};
use common::dms::block_of;
use common::push::quick;
use common::remote_peer::Reply;
use re_ofscp_server::push::Pace;
use serde_json::{Value, json};

/// A push service that takes this long makes its user rest for four
/// times as long (more than a second does, `push/known.rs`).
const SLOW: Duration = Duration::from_millis(1200);

/// A ring push that took long makes its user rest, but the ring-ended
/// push that follows it is sent all the same.
#[tokio::test]
async fn the_ring_ended_push_waits_out_no_rest() {
    let p = DirectPush::new().await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    p.peer.set("/sub/alice", Reply::new(201, "").delayed(SLOW));
    let mut bob = d.connect(&d.bob, "10.9.4.1").await;
    d.ring(&mut bob, &d.bob, &d.alice).await;
    common::direct::ended(&mut bob).await;
    p.flush().await;
    let mut got = kinds(&phone.payloads(&p.peer));
    got.sort_unstable();
    assert_eq!(got, ["call", "callEnded", "missedCall"]);
}

/// A user with one push of the call lane's rate left gets the ring push,
/// and the ring-ended push still stops the phone.
#[tokio::test]
async fn the_ring_ended_push_spends_no_rate() {
    let pace = Pace {
        per_user: (1, 1),
        ..quick()
    };
    let p = DirectPush::with(pace, None).await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    let mut bob = d.connect(&d.bob, "10.9.5.1").await;
    d.ring(&mut bob, &d.bob, &d.alice).await;
    p.flush().await;
    assert_eq!(kinds(&phone.payloads(&p.peer)), ["call"]);
    common::direct::ended(&mut bob).await;
    p.flush().await;
    let mut got = kinds(&phone.payloads(&p.peer));
    got.sort_unstable();
    assert_eq!(got, ["call", "callEnded", "missedCall"]);
}

/// A second ring while its callee rests after a slow ring push: its ring
/// push waits out the rest, and is sent while it still rings.
#[tokio::test]
async fn a_ring_push_waits_out_its_user_s_rest() {
    let p = DirectPush::with(quick(), Some(Duration::from_secs(10))).await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    p.peer.set("/sub/alice", Reply::new(201, "").delayed(SLOW));
    let mut bob = d.connect(&d.bob, "10.9.6.1").await;
    let mut eve = d.connect(&d.eve, "10.9.6.2").await;
    d.ring(&mut bob, &d.bob, &d.alice).await;
    // Bob's ring push is being sent: eve's queues behind it, and its turn
    // comes once alice rests.
    common::push::until("bob's ring push", || p.peer.hits("/sub/alice") == 1).await;
    d.ring(&mut eve, &d.eve, &d.alice).await;
    p.flush().await;
    assert_eq!(kinds(&phone.payloads(&p.peer)), ["call", "call"]);
}

/// What happens to eve's ring while its push waits out alice's rest.
#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    /// Eve hangs up: the ring ends `cancelled`.
    Cancelled,
    /// Alice blocks eve (§6.8); the ring rings on (§9.7).
    Blocked,
}

/// Eve rings alice while she rests after bob's slow ring push, so eve's
/// ring push is put off until the rest ends; `meanwhile` happens before
/// it does. The pushes alice's phone got (each `data`), once all are
/// sent, and bob's call's id.
async fn put_off(meanwhile: Meanwhile) -> (Vec<Value>, String) {
    // Rings outlast the rest (four times `SLOW`, after it).
    let p = DirectPush::with(quick(), Some(Duration::from_secs(15))).await;
    let d = &p.d;
    let phone = p.browser(&d.alice, "/sub/alice").await;
    p.peer.set("/sub/alice", Reply::new(201, "").delayed(SLOW));
    let mut bob = d.connect(&d.bob, "10.9.7.1").await;
    let mut eve = d.connect(&d.eve, "10.9.7.2").await;
    let bobs = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    common::push::until("bob's ring push", || p.peer.hits("/sub/alice") == 1).await;
    let call = text(&d.ring(&mut eve, &d.eve, &d.alice).await["data"]["call"]["id"]);
    // Bob's ring push ends, alice rests, and eve's ring push, whose turn
    // comes then, is put off: well before the rest ends.
    tokio::time::sleep(SLOW + Duration::from_millis(500)).await;
    // Eve's ring push really is put off (neither sent nor dropped), so
    // what follows exercises the check made when it is finally sent.
    assert_eq!(
        p.peer.hits("/sub/alice"),
        1,
        "only bob's ring push was sent"
    );
    let push = d.env.state.push.as_ref().unwrap();
    assert!(
        push.unfinished() > 0,
        "eve's ring push is put off, not dropped"
    );
    match meanwhile {
        Meanwhile::Cancelled => {
            eve.command("call.leave", json!({"call": call})).await;
            assert_eq!(ended(&mut eve).await["data"]["reason"], "cancelled");
        }
        Meanwhile::Blocked => block_of(&d.env, &d.alice, &d.eve).await,
    }
    // Waits out the rest, and the put-off push.
    p.flush().await;
    let got = phone.payloads(&p.peer);
    (got.iter().map(|v| v["data"].clone()).collect(), bobs)
}

/// A ring push put off by a rest is not sent once its ring has ended,
/// nor (as it was never sent) its ring-ended push; the missed call is.
#[tokio::test]
async fn a_put_off_ring_push_whose_ring_ended_sends_nothing() {
    let (got, bobs) = put_off(Meanwhile::Cancelled).await;
    let mut kinds: Vec<_> = got.iter().map(|d| text(&d["type"])).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["call", "missedCall"], "{got:?}");
    let ring = got.iter().find(|d| d["type"] == "call").unwrap();
    assert_eq!(ring["callId"], bobs.as_str(), "only bob's ring: {got:?}");
}

/// A ring push put off by a rest is not sent once its callee blocks the
/// caller, though the ring rings on.
#[tokio::test]
async fn a_put_off_ring_push_of_a_blocked_caller_sends_nothing() {
    let (got, bobs) = put_off(Meanwhile::Blocked).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["type"], "call");
    assert_eq!(got[0]["callId"], bobs.as_str());
}
