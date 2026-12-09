//! Who can learn of a direct call (§9.7 *Who is a participant*, §7.4;
//! decision 0028, *Direct calls*): only its two parties. Anyone else who
//! joins the conversation's `dmId` is checked as for a ring whether or not
//! there is a call, so the answer, the tokens spent and the `iceServers`
//! minted are the same either way. And a caller out of rings costs the ICE
//! provider nothing (§9.9).

mod common;

use axum::http::StatusCode;
use common::calls::error_for;
use common::cloudflare::{MINT, answer, stand_in};
use common::direct::{Direct, ended, rung, text};
use common::dms::{dm, settings};
use common::remote_peer::{RemotePeer, Reply};
use common::ws::Client;
use re_ofscp_server::calls::limits::ACTOR_BURST;
use serde_json::{Value, json};

/// Probes enough to spend a whole per-actor bucket twice over, were any
/// of them to take a token.
const PROBES: u32 = 2 * ACTOR_BURST + 1;

/// The provider, minting through a Cloudflare stand-in that answers.
async fn minting() -> (RemotePeer, Direct) {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(201, &answer()));
    let d = Direct::minting(stand_in(&peer, |_| {})).await;
    (peer, d)
}

/// The `data` of the error `client` gets for joining with `data`.
async fn refusal(client: &mut Client, data: &Value) -> Value {
    let id = client.command("call.join", data.clone()).await;
    let e = error_for(client, &id).await;
    e["data"].clone()
}

/// Eve, no party to bob and alice's conversation, joins its `dmId` with
/// and without `to`, and reads its call: she gets the same answers, spends
/// the same tokens (none from the per-actor bucket: `PROBES` joins never
/// meet `too_many_requests`) and mints nothing, whether or not the two are
/// in a call.
#[tokio::test]
async fn a_stranger_cannot_tell_whether_two_others_are_in_a_call() {
    let (peer, d) = minting().await;
    settings(&d.env, &d.alice, "authenticated", "refuse").await;
    let ba = dm(&d.bob, &d.alice);
    let probes = [
        json!({"dmId": ba, "to": d.alice.actor}),
        json!({"dmId": ba, "to": d.bob.actor}),
        json!({"dmId": ba}),
    ];
    let mut eve = d.connect(&d.eve, "10.8.6.3").await;

    let mut idle = Vec::new();
    for data in &probes {
        idle.push(refusal(&mut eve, data).await);
    }
    let idle_snapshot = d.snapshot(Some(&d.eve), &ba).await;
    assert_eq!(peer.hits(MINT), 0, "nobody joined anything");

    let mut alice = d.connect(&d.alice, "10.8.6.1").await;
    let mut bob = d.connect(&d.bob, "10.8.6.2").await;
    d.ring(&mut bob, &d.bob, &d.alice).await;
    rung(&mut alice).await;
    assert_eq!(peer.hits(MINT), 1, "bob's ring minted his session's");

    for (data, before) in probes.iter().zip(&idle) {
        let during = refusal(&mut eve, data).await;
        assert_eq!(&during, before, "{data}: the call shows");
        assert_eq!(during["code"], "not_found", "{data}: {during}");
    }
    assert_eq!(
        d.snapshot(Some(&d.eve), &ba).await,
        idle_snapshot,
        "the snapshot shows the call"
    );
    assert_eq!(idle_snapshot.0, StatusCode::NOT_FOUND);
    for n in 0..PROBES {
        let e = refusal(&mut eve, &probes[0]).await;
        assert_eq!(e, idle[0], "probe {n} during the call: {e}");
    }
    assert_eq!(peer.hits(MINT), 1, "a stranger's probe minted iceServers");
}

/// The same, after the call: the answers a stranger gets while it lasts
/// are those she gets once it has ended.
#[tokio::test]
async fn a_stranger_cannot_tell_that_a_call_ended() {
    let (peer, d) = minting().await;
    let ba = dm(&d.bob, &d.alice);
    let probe = json!({"dmId": ba, "to": d.alice.actor});
    let mut alice = d.connect(&d.alice, "10.8.7.1").await;
    let mut bob = d.connect(&d.bob, "10.8.7.2").await;
    let mut eve = d.connect(&d.eve, "10.8.7.3").await;

    let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
    rung(&mut alice).await;
    let during = refusal(&mut eve, &probe).await;
    bob.command("call.leave", json!({"call": call_id})).await;
    ended(&mut alice).await;
    let after = refusal(&mut eve, &probe).await;
    assert_eq!(during, after);
    assert_eq!(peer.hits(MINT), 1, "only bob's ring minted");
}

/// A caller out of rings is refused `too_many_requests` before anything is
/// minted for it (§9.9; 0028, *Rate limits*): five rings mint five times,
/// the sixth not at all.
#[tokio::test]
async fn a_caller_out_of_rings_mints_nothing() {
    let (peer, d) = minting().await;
    let mut alice = d.connect(&d.alice, "10.8.8.1").await;
    let mut bob = d.connect(&d.bob, "10.8.8.2").await;
    settings(&d.env, &d.alice, "authenticated", "refuse").await;
    for _ in 0..5 {
        let call_id = text(&d.ring(&mut bob, &d.bob, &d.alice).await["data"]["call"]["id"]);
        rung(&mut alice).await;
        bob.command("call.leave", json!({"call": call_id})).await;
        ended(&mut alice).await;
    }
    assert_eq!(peer.hits(MINT), 5);
    let data = json!({"dmId": dm(&d.bob, &d.alice), "to": d.alice.actor});
    let e = refusal(&mut bob, &data).await;
    assert_eq!(e["code"], "too_many_requests", "{e}");
    assert_eq!(peer.hits(MINT), 5, "the refused ring minted iceServers");
}
