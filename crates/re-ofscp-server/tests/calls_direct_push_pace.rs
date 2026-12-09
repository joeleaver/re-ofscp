//! A direct call's pushes and the push pace (decision 0028, **Pushes and
//! missed calls**; 0024, *Queueing*): the ring-ended push spends no rate
//! and waits out no rest, so a phone that rang always stops, and a ring
//! push whose user rests is sent when the rest ends while its ring still
//! rings, rather than dropped.

mod common;

use std::time::Duration;

use common::direct_push::{DirectPush, kinds};
use common::push::quick;
use common::remote_peer::Reply;
use re_ofscp_server::push::Pace;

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
