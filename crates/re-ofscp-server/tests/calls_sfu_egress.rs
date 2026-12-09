//! The forwarding unit's switch and limits end to end (decision 0028,
//! *Infrastructure*, *Egress*, *Delivery* stage 4b): `sfu` is advertised,
//! with `simulcast`, only when `CALLS_SFU_ENABLED` is set with the public
//! address, and the unit then binds the guest port on loopback; a join
//! that would add a receiver the provider-wide egress budget cannot carry,
//! or that comes once the month's egress has reached its ceiling, is
//! refused `service_unavailable` (503), after every check §9.3 orders and
//! changing nothing; a running call goes on; mesh calls are unaffected;
//! the month's meter survives a restart. Every event and document is
//! validated against the spec's schemas.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::accounts::{EnvOptions, env_with, restarted_with_sfu};
use common::calls::{World, error_for};
use common::groups::{Env, call};
use common::harness::SIGNED_AT;
use common::ws::{Client, serve};
use common::{assert_valid, schema};
use ofscp_core::wire::SessionId;
use re_ofscp_server::calls::sfu::{Capacity, DATAGRAM_OVERHEAD_BYTES, Load};
use re_ofscp_server::discovery::PATH;
use re_ofscp_server::router;
use serde_json::{Value, json};

/// The SFU switched on, with the production public address.
fn switched_on() -> Vec<(&'static str, String)> {
    vec![
        ("CALLS_SFU_ENABLED", "true".to_owned()),
        ("CALLS_SFU_PUBLIC_IP", "54.39.17.150".to_owned()),
        ("CALLS_SFU_PUBLIC_PORT", "24000".to_owned()),
    ]
}

/// [`switched_on`] with `extra`.
fn switched_on_with(extra: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    let mut vars = switched_on();
    vars.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
    vars
}

/// The provider's discovery document, validated.
async fn discovery(env: &Env) -> Value {
    let (s, doc) = call(env, None, "GET", PATH, None).await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_valid(&schema("provider-discovery.json"), &doc);
    doc
}

/// The world's forwarding unit's capacity.
fn capacity(w: &World) -> &Arc<Capacity> {
    w.env
        .state
        .calls
        .as_ref()
        .and_then(|c| c.sfu_capacity())
        .expect("a forwarding unit")
}

/// Send `payload` bytes' worth of datagram, as the media loop meters one.
fn send(w: &World, payload: u64) {
    let payload = payload - DATAGRAM_OVERHEAD_BYTES;
    capacity(w).sent(usize::try_from(payload).unwrap());
}

/// The error answering `client`'s join, validated: (code, status, message).
async fn refused_join(w: &World, client: &mut Client) -> (String, u64, String) {
    let id = client.command("call.join", w.join_data(json!({}))).await;
    let e = error_for(client, &id).await;
    (
        e["data"]["code"].as_str().unwrap().to_owned(),
        e["data"]["status"].as_u64().unwrap(),
        e["data"]["message"].as_str().unwrap().to_owned(),
    )
}

/// How many participants the call snapshot lists.
async fn participants(w: &World) -> usize {
    w.snapshot(&w.alice).await["participants"]
        .as_array()
        .unwrap()
        .len()
}

/// `client` joins; the call's id.
async fn joins(w: &World, client: &mut Client) -> String {
    let ack = w.join_call(client, json!({})).await;
    ack["data"]["call"]["id"].as_str().unwrap().to_owned()
}

/// `sfu` (with its caps and `simulcast`) is advertised beside `mesh` only
/// when the switch is on with the public address, and channel calls are
/// then hosted in it; not by default, and not for the test seam alone.
#[tokio::test]
async fn sfu_is_advertised_only_when_switched_on() {
    let on = World::sfu_with(switched_on()).await;
    let doc = discovery(&on.env).await;
    let calls = &doc["capabilities"]["calls"];
    assert!(calls.get("mesh").is_some(), "{doc}");
    assert_eq!(
        calls["sfu"],
        json!({"maxParticipants": 25, "maxVideoTracks": 16, "simulcast": true}),
        "{doc}"
    );
    let mut alice = on.connect(&on.alice, "10.6.0.1").await;
    let ack = on.join_call(&mut alice, json!({})).await;
    assert_eq!(ack["data"]["call"]["topology"], "sfu", "{ack}");

    let default = World::new().await;
    let seam = World::sfu().await;
    let unswitched = World::sfu_with(switched_on()[1..].to_vec()).await;
    for (name, w) in [
        ("default", &default),
        ("the seam alone", &seam),
        ("the address without the switch", &unswitched),
    ] {
        let doc = discovery(&w.env).await;
        let calls = &doc["capabilities"]["calls"];
        assert!(calls.get("mesh").is_some(), "{name}: {doc}");
        assert!(calls.get("sfu").is_none(), "{name}: {doc}");
    }
    let mut alice = default.connect(&default.alice, "10.6.0.2").await;
    let ack = default.join_call(&mut alice, json!({})).await;
    assert_eq!(ack["data"]["call"]["topology"], "mesh", "{ack}");
}

/// Switched on in production (no seam), the unit binds
/// `127.0.0.1:CALLS_SFU_GUEST_PORT` (0028, *Infrastructure*).
#[tokio::test]
async fn switched_on_the_unit_binds_the_guest_port_on_loopback() {
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut vars = switched_on();
    vars.push(("CALLS_SFU_GUEST_PORT", port.to_string()));
    let env = env_with(EnvOptions {
        calls: true,
        vars,
        ..EnvOptions::default()
    })
    .await;
    let hub = env.state.calls.as_ref().expect("calls are hosted");
    assert!(hub.sfu_capacity().is_some(), "the unit runs");
    let taken = std::net::UdpSocket::bind(("127.0.0.1", port));
    assert_eq!(
        taken.map_err(|e| e.kind()).err(),
        Some(std::io::ErrorKind::AddrInUse),
        "the unit holds the guest port"
    );
    let doc = discovery(&env).await;
    assert!(doc["capabilities"]["calls"].get("sfu").is_some(), "{doc}");
}

/// With room for two receivers' audio and lowest layers (64 kbit/s each in
/// a 144 kbit/s media budget: 75 % of 24 000 bytes/s of egress), the third
/// joiner is refused `service_unavailable` (503) and nothing changes. The
/// refusal comes after every check §9.3 orders: an outsider still gets
/// its own refusal, and `call_full` still wins. A leave frees the share.
#[tokio::test]
async fn a_receiver_the_egress_budget_cannot_carry_is_refused_last() {
    let w = World::sfu_with(switched_on_with(&[("CALLS_SFU_EGRESS_BPS", "24000")])).await;
    let mut alice = w.connect(&w.alice, "10.6.1.1").await;
    let mut mia = w.connect(&w.mia, "10.6.1.2").await;
    let mut max = w.connect(&w.max, "10.6.1.3").await;
    let mut eve = w.connect(&w.eve, "10.6.1.4").await;
    let call_id = joins(&w, &mut alice).await;
    joins(&w, &mut mia).await;

    let (code, status, message) = refused_join(&w, &mut max).await;
    assert_eq!((code.as_str(), status), ("service_unavailable", 503));
    assert!(message.contains("call capacity is in use"), "{message}");
    assert_eq!(participants(&w).await, 2, "a refusal changes nothing");

    // §9.3's own refusals come first.
    let (code, status, _) = refused_join(&w, &mut eve).await;
    assert!(
        matches!(code.as_str(), "forbidden" | "not_found") && status != 503,
        "{code} {status}"
    );
    let limit = |l: Value| Some(json!({"callLimit": l}));
    let (s, body) = call(
        &w.env,
        Some(&w.alice),
        "PATCH",
        &w.path(""),
        limit(json!(2)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (code, status, _) = refused_join(&w, &mut max).await;
    assert_eq!((code.as_str(), status), ("call_full", 409));
    let (s, body) = call(
        &w.env,
        Some(&w.alice),
        "PATCH",
        &w.path(""),
        limit(Value::Null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");

    // mia's leave releases her share: max fits.
    let id = mia.command("call.leave", json!({"call": call_id})).await;
    let left = mia.next_of("call.left").await;
    assert_eq!(left["correlationId"], id, "{left}");
    joins(&w, &mut max).await;
    assert_eq!(participants(&w).await, 2);
}

/// When every receiver the media loop last measured leaves before it
/// measures again (it measures nothing once no connection is left), their
/// floors go with their leaves: a later join is admitted, not refused
/// until a restart.
#[tokio::test]
async fn receivers_that_all_leave_hold_no_egress_against_later_joins() {
    // 144 kbit/s of media.
    let w = World::sfu_with(switched_on_with(&[("CALLS_SFU_EGRESS_BPS", "24000")])).await;
    let mut alice = w.connect(&w.alice, "10.6.4.1").await;
    let mut mia = w.connect(&w.mia, "10.6.4.2").await;
    let mut max = w.connect(&w.max, "10.6.4.3").await;
    let ack = w.join_call(&mut alice, json!({})).await;
    let call_id = ack["data"]["call"]["id"].as_str().unwrap().to_owned();
    let alice_session = ack["data"]["session"].as_str().unwrap().to_owned();
    let ack = w.join_call(&mut mia, json!({})).await;
    let mia_session = ack["data"]["session"].as_str().unwrap().to_owned();
    // The loop's last measurement: 140 kbit/s of floors.
    capacity(&w).publish(Load {
        receivers: [(alice_session, 70_000), (mia_session, 70_000)]
            .into_iter()
            .map(|(s, bps)| (SessionId::new(&s).unwrap(), bps))
            .collect(),
        calls: Default::default(),
    });
    let (code, status, _) = refused_join(&w, &mut max).await;
    assert_eq!((code.as_str(), status), ("service_unavailable", 503));

    for client in [&mut alice, &mut mia] {
        let id = client.command("call.leave", json!({"call": call_id})).await;
        let left = client.next_of("call.left").await;
        assert_eq!(left["correlationId"], id, "{left}");
    }
    joins(&w, &mut max).await;
}

/// Once the month's egress reaches `CALLS_SFU_MONTHLY_BYTES`, a new `sfu`
/// join is refused 503 saying the provider's monthly call capacity is used
/// up, while the running call goes on.
#[tokio::test]
async fn at_the_monthly_ceiling_new_joins_are_refused_and_running_calls_go_on() {
    let w = World::sfu_with(switched_on_with(&[("CALLS_SFU_MONTHLY_BYTES", "100000")])).await;
    let mut alice = w.connect(&w.alice, "10.6.2.1").await;
    let mut mia = w.connect(&w.mia, "10.6.2.2").await;
    let mut max = w.connect(&w.max, "10.6.2.3").await;
    let call_id = joins(&w, &mut alice).await;
    joins(&w, &mut mia).await;
    send(&w, 99_999);
    // One byte short: still admitted.
    joins(&w, &mut max).await;
    let id = max.command("call.leave", json!({"call": call_id})).await;
    let left = max.next_of("call.left").await;
    assert_eq!(left["correlationId"], id, "{left}");
    send(&w, DATAGRAM_OVERHEAD_BYTES + 1);
    assert!(capacity(&w).usage().1 >= 100_000);

    let (code, status, message) = refused_join(&w, &mut max).await;
    assert_eq!((code.as_str(), status), ("service_unavailable", 503));
    assert!(
        message.contains("monthly call capacity is used up"),
        "{message}"
    );
    // The call runs on: its participants stay, and update.
    assert_eq!(participants(&w).await, 2);
    let id = alice
        .command("call.update", json!({"call": call_id, "muted": true}))
        .await;
    let ack = alice.next_of("call.updated").await;
    assert_eq!(ack["correlationId"], id, "{ack}");
    assert_valid(&schema("ws/call-updated.json"), &ack);
}

/// Mesh calls ignore the forwarding unit's limits: without the switch a
/// provider with a one-byte ceiling and a one-byte-per-second budget still
/// hosts them.
#[tokio::test]
async fn mesh_calls_are_unaffected_by_the_sfu_limits() {
    let w = World::with_vars(vec![
        ("CALLS_SFU_EGRESS_BPS", "1".to_owned()),
        ("CALLS_SFU_MONTHLY_BYTES", "1".to_owned()),
    ])
    .await;
    assert!(w.env.state.calls.as_ref().unwrap().sfu_capacity().is_none());
    let _clients = w.full_call().await;
    assert_eq!(participants(&w).await, 3);
}

/// The month's meter is stored and read back by the next process, never
/// lowered by a writer that has seen less, and enforces the ceiling after
/// the restart.
#[tokio::test]
async fn the_meter_survives_a_restart() {
    let vars = switched_on();
    let w = World::sfu_with(vars.clone()).await;
    let hub = w.env.state.calls.as_ref().unwrap();
    send(&w, 5_000);
    hub.flush_meter().await.unwrap();
    assert_eq!(capacity(&w).usage().1, 5_000);

    let again = restarted_with_sfu(&w.env, &vars).await;
    let next = again.calls.as_ref().unwrap();
    let (month, bytes) = next.sfu_capacity().unwrap().usage();
    // The test clock's month.
    assert_eq!((month.key().as_str(), bytes), ("2026-01", 5_000));

    // The first process sends more; the second, behind, writes after it.
    send(&w, 1_000);
    hub.flush_meter().await.unwrap();
    next.flush_meter().await.unwrap();
    let third = restarted_with_sfu(&w.env, &vars).await;
    let (_, bytes) = third
        .calls
        .as_ref()
        .unwrap()
        .sfu_capacity()
        .unwrap()
        .usage();
    assert_eq!(bytes, 6_000, "the stored meter never goes down");

    // A ceiling the stored month has reached refuses joins after restart.
    let ceiling = switched_on_with(&[("CALLS_SFU_MONTHLY_BYTES", "6000")]);
    let capped = restarted_with_sfu(&w.env, &ceiling).await;
    let addr = serve(router(capped)).await;
    let mut max = Client::connect(addr, "10.6.3.1").await;
    max.authenticate(
        &w.max.actor,
        &w.max.key_id,
        &w.max.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    let (code, status, message) = refused_join(&w, &mut max).await;
    assert_eq!((code.as_str(), status), ("service_unavailable", 503));
    assert!(message.contains("monthly"), "{message}");
}
