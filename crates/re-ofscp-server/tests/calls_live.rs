//! Calls on a provider that hosts them (§9; decision 0028), over real
//! WebSockets and a real rhypedb: what discovery advertises, and the
//! `call.join` / `call.leave` / `call.update` / `call.signal` round trips,
//! the ordering rule among them, and the snapshot each step leaves behind.
//! Every response and event is validated against the spec's schemas.

mod common;

use std::collections::BTreeSet;

use axum::http::StatusCode;
use common::accounts::{COTURN_SECRET, COTURN_URLS};
use common::calls::{QUIET, World, error_for, ice_signal, participant_event};
use common::groups::call;
use common::{assert_valid, schema};
use re_ofscp_server::Config;
use re_ofscp_server::discovery::{PATH, document};
use serde_json::{Value, json};

/// The provider's discovery document, validated.
async fn discovery(w: &World) -> Value {
    let (s, doc) = call(&w.env, None, "GET", PATH, None).await;
    assert_eq!(s, StatusCode::OK, "{doc}");
    assert_valid(&schema("provider-discovery.json"), &doc);
    doc
}

#[tokio::test]
async fn discovery_advertises_mesh_once_switched_on_with_an_ice_provider() {
    let w = World::new().await;
    let doc = discovery(&w).await;
    let calls = &doc["capabilities"]["calls"];
    assert_eq!(
        calls,
        &json!({
            "mesh": {"maxParticipants": 8, "maxVideoTracks": 4},
            "directCalls": true,
            "ringSeconds": 45
        }),
        "mesh and direct calls, no sfu"
    );
}

#[tokio::test]
async fn discovery_advertises_no_calls_without_an_ice_provider() {
    let w = World::with(false).await;
    let doc = discovery(&w).await;
    assert!(doc["capabilities"].get("calls").is_none(), "{doc}");
}

/// An ICE provider alone advertises nothing: production has the TURN
/// secrets set, and calls are turned on only by the operator's switch
/// (0028, *Capability gate*).
#[tokio::test]
async fn discovery_advertises_no_calls_until_switched_on() {
    let w = World::ice_without_switch().await;
    let doc = discovery(&w).await;
    assert!(doc["capabilities"].get("calls").is_none(), "{doc}");
}

/// A configured SFU is still not advertised: the forwarding unit is built
/// but switched on only by a test seam until stage 4b, and §9.1 forbids
/// offering a topology no join can use (0028, *Delivery*).
#[test]
fn a_configured_sfu_is_not_advertised() {
    let config = Config::from_lookup(|k| match k {
        "DOMAIN" => Some("providera.com".into()),
        "PROVIDER_SIGNING_KEY" => Some(common::PROVIDER_SIGNING_KEY.into()),
        "CALLS_ENABLED" => Some("true".into()),
        "CALLS_TURN_COTURN_SECRET" => Some(COTURN_SECRET.into()),
        "CALLS_TURN_COTURN_URLS" => Some(COTURN_URLS.into()),
        "CALLS_SFU_PUBLIC_IP" => Some("203.0.113.7".into()),
        "CALLS_SFU_PUBLIC_PORT" => Some("3479".into()),
        _ => None,
    })
    .unwrap();
    assert!(
        config.calls.sfu.public_addr.is_some(),
        "the SFU is configured"
    );
    // Never `sfu` at the source, which gates hosting as well as discovery.
    assert_eq!(config.calls.capabilities().unwrap().sfu, None);
    let doc = serde_json::to_value(document(&config, false, None)).unwrap();
    assert_valid(&schema("provider-discovery.json"), &doc);
    assert_eq!(
        doc["capabilities"]["calls"],
        json!({
            "mesh": {"maxParticipants": 8, "maxVideoTracks": 4},
            "directCalls": true,
            "ringSeconds": 45
        })
    );
}

/// The first join starts the call (`call.started` to the channel), a
/// second join is `call.participant` `joined` to everyone, leaving is
/// `left`, and the last leave ends it (`call.ended`). Snapshots follow.
#[tokio::test]
async fn joins_and_leaves_start_fill_and_end_the_call() {
    let w = World::new().await;
    let mut alice = w.watching(&w.alice, "10.0.1.1").await;
    let mut max = w.watching(&w.max, "10.0.1.2").await;
    let mut mia = w.connect(&w.mia, "10.0.1.3").await;
    assert_eq!(w.snapshot(&w.max).await, json!({"state": "inactive"}));

    // alice starts it.
    let id = alice.command("call.join", w.join_data(json!({}))).await;
    let started = alice.next_of("call.started").await;
    assert_valid(&schema("ws/call-started.json"), &started);
    let ack = alice.next_of("call.joined").await;
    assert_valid(&schema("ws/call-joined.json"), &ack);
    assert_eq!(ack["correlationId"], id);
    let call_id = ack["data"]["call"]["id"].as_str().unwrap().to_owned();
    let alice_session = ack["data"]["session"].as_str().unwrap().to_owned();
    assert_eq!(ack["data"]["call"]["topology"], "mesh");
    assert_eq!(
        ack["data"]["call"]["participants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let ice = ack["data"]["iceServers"].as_array().unwrap();
    assert!(
        ice.iter()
            .any(|s| s["username"].is_string() && s["credential"].is_string()),
        "a TURN entry with a minted credential: {ack}"
    );
    let seen = max.next_of("call.started").await;
    assert_valid(&schema("ws/call-started.json"), &seen);
    assert_eq!(seen["data"]["call"]["id"], call_id);

    // mia, who is not subscribed, joins: everyone hears it, her included.
    let ack = w.join_call(&mut mia, json!({"camera": true})).await;
    let mia_session = ack["data"]["session"].as_str().unwrap().to_owned();
    assert_ne!(mia_session, alice_session);
    assert_eq!(
        ack["data"]["call"]["participants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for c in [&mut alice, &mut max] {
        let e = participant_event(c).await;
        assert_eq!(e["data"]["state"], "joined");
        assert_eq!(e["data"]["participant"]["session"], mia_session.as_str());
        assert_eq!(e["data"]["participant"]["user"], w.mia.actor.as_str());
    }

    let snap = w.snapshot(&w.max).await;
    assert_eq!(snap["id"], call_id.as_str());
    assert_eq!(snap["participants"].as_array().unwrap().len(), 2);
    let (s, channel) = call(&w.env, Some(&w.max), "GET", &w.path(""), None).await;
    assert_eq!(s, StatusCode::OK, "{channel}");
    assert_valid(&schema("channel.json"), &channel);
    assert_eq!(channel["call"]["state"], "active", "{channel}");

    // eve cannot read the channel, so the call answers as the channel does.
    let (want, _) = call(&w.env, Some(&w.eve), "GET", &w.path(""), None).await;
    let (s, body) = call(&w.env, Some(&w.eve), "GET", &w.path("/call"), None).await;
    assert_ne!(s, StatusCode::OK, "{body}");
    assert_eq!(s, want, "{body}");

    // mia leaves.
    let id = mia.command("call.leave", json!({"call": call_id})).await;
    let left = mia.next_of("call.left").await;
    assert_valid(&schema("ws/call-left.json"), &left);
    assert_eq!(left["correlationId"], id);
    for c in [&mut alice, &mut max] {
        let e = participant_event(c).await;
        assert_eq!(e["data"]["state"], "left");
        assert_eq!(e["data"]["reason"], "left");
        assert_eq!(e["data"]["participant"]["session"], mia_session.as_str());
    }

    // alice leaves: the call is over.
    alice.command("call.leave", json!({"call": call_id})).await;
    alice.next_of("call.left").await;
    let ended = max.next_of("call.ended").await;
    assert_valid(&schema("ws/call-ended.json"), &ended);
    assert_eq!(ended["data"]["callId"], call_id.as_str());
    assert_eq!(ended["data"]["reason"], "empty");
    assert_eq!(w.snapshot(&w.max).await, json!({"state": "inactive"}));
}

#[tokio::test]
async fn an_update_is_acknowledged_and_heard() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.0.2.1").await;
    let mut mia = w.connect(&w.mia, "10.0.2.2").await;
    let call_id = w.join_call(&mut alice, json!({})).await["data"]["call"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    w.join_call(&mut mia, json!({})).await;
    participant_event(&mut alice).await;

    let data = json!({"call": call_id, "muted": true, "deafened": true});
    let id = mia.command("call.update", data).await;
    let ack = mia.next_of("call.updated").await;
    assert_valid(&schema("ws/call-updated.json"), &ack);
    assert_eq!(ack["correlationId"], id);
    assert_eq!(ack["data"]["participant"]["muted"], true);
    assert_eq!(ack["data"]["participant"]["deafened"], true);
    let e = participant_event(&mut alice).await;
    assert_eq!(e["data"]["state"], "updated");
    assert_eq!(e["data"]["participant"]["deafened"], true);

    // Deafened but unmuted breaks §9.5: refused, nothing changes.
    let id = mia
        .command("call.update", json!({"call": call_id, "muted": false}))
        .await;
    let e = error_for(&mut mia, &id).await;
    assert_eq!(e["data"]["code"], "bad_request", "{e}");
    assert!(
        alice.silent_for(QUIET).await,
        "a refused update is not heard"
    );
}

/// §9.3 ordering: every peer sees `call.participant` `joined` before any
/// `call.signal` from the new session, even when the joiner signals
/// without waiting for its ack.
#[tokio::test]
async fn a_peer_hears_the_join_before_the_joiners_signal() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.0.3.1").await;
    let mut mia = w.connect(&w.mia, "10.0.3.2").await;
    let ack = w.join_call(&mut alice, json!({})).await;
    let call_id = ack["data"]["call"]["id"].as_str().unwrap().to_owned();
    let alice_session = ack["data"]["session"].as_str().unwrap().to_owned();

    // Both commands go out back to back.
    let join = mia.command("call.join", w.join_data(json!({}))).await;
    mia.command("call.signal", ice_signal(&call_id, &alice_session))
        .await;

    let first = alice
        .next_of_any(&["call.participant", "call.signal"])
        .await;
    assert_eq!(first["type"], "call.participant", "{first}");
    assert_eq!(first["data"]["state"], "joined");
    let mia_session = first["data"]["participant"]["session"].clone();
    let signal = alice.next_of("call.signal").await;
    assert_valid(&schema("ws/call-signal-event.json"), &signal);
    assert_eq!(signal["data"]["from"], mia_session);
    assert_eq!(signal["data"]["fromUser"], w.mia.actor.as_str());
    assert_eq!(signal["data"]["call"], call_id.as_str());
    assert!(signal.get("correlationId").is_none(), "{signal}");
    let ack = mia.next_of("call.joined").await;
    assert_eq!(ack["correlationId"], join);

    // A signal back reaches mia's one connection.
    alice
        .command(
            "call.signal",
            ice_signal(&call_id, mia_session.as_str().unwrap()),
        )
        .await;
    let back = mia.next_of("call.signal").await;
    assert_valid(&schema("ws/call-signal-event.json"), &back);
    assert_eq!(back["data"]["from"], alice_session.as_str());
}

/// Someone who is not in the call cannot signal into it.
#[tokio::test]
async fn an_outsider_cannot_signal() {
    let w = World::new().await;
    let mut alice = w.connect(&w.alice, "10.0.4.1").await;
    let mut max = w.connect(&w.max, "10.0.4.2").await;
    let ack = w.join_call(&mut alice, json!({})).await;
    let call_id = ack["data"]["call"]["id"].as_str().unwrap();
    let session = ack["data"]["session"].as_str().unwrap();
    let id = max
        .command("call.signal", ice_signal(call_id, session))
        .await;
    let e = error_for(&mut max, &id).await;
    assert_eq!(e["data"]["status"], 404, "{e}");
    assert!(alice.silent_for(QUIET).await, "nothing was relayed");
}

/// Who is in the call, by a snapshot's `participants`.
fn users(participants: &Value) -> BTreeSet<String> {
    participants
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["user"].as_str().unwrap().to_owned())
        .collect()
}

/// PR #96's blocker, through the real hub, registry and fan-out worker
/// (0028, *Audience*; `calls/snapshots.rs`). max watches the channel. The
/// worker lags (held, as behind a slow access read) while alice joins;
/// then max joins, his snapshot already showing her, she leaves (he hears
/// it as a participant, at once), and he leaves. When the worker catches
/// up, alice's join must not reach him: his snapshot covered it, and her
/// leave, which he got first, is not sent again. Delivered late, it would
/// leave her in his view of the call for good.
#[tokio::test]
async fn a_subscriber_that_joins_and_leaves_while_the_fan_out_lags_keeps_a_true_view() {
    let w = World::new().await;
    let hub = w.env.state.calls.as_ref().expect("calls are hosted");
    let mut max = w.watching(&w.max, "10.0.5.1").await;
    let mut mia = w.connect(&w.mia, "10.0.5.2").await;
    let mut alice = w.connect(&w.alice, "10.0.5.3").await;
    let ack = w.join_call(&mut mia, json!({})).await;
    let call_id = ack["data"]["call"]["id"].as_str().unwrap().to_owned();
    max.next_of("call.started").await;

    let held = hub.hold_fanout();
    w.join_call(&mut alice, json!({})).await;
    let joined = w.join_call(&mut max, json!({})).await;
    let mut view = users(&joined["data"]["call"]["participants"]);
    assert!(view.contains(w.alice.actor.as_str()), "{joined}");
    let id = alice.command("call.leave", json!({"call": call_id})).await;
    assert_eq!(alice.next_of("call.left").await["correlationId"], id);
    max.command("call.leave", json!({"call": call_id})).await;
    // The worker catches up, then delivers mia's update, a later step, to
    // max: once he has it, he has had everything queued before it.
    drop(held);
    let update = json!({"call": call_id, "muted": true});
    mia.command("call.update", update).await;
    mia.next_of("call.updated").await;

    let mut heard = Vec::new();
    loop {
        let e = max.event().await;
        heard.push(e.clone());
        let data = &e["data"];
        let user = data["participant"]["user"].as_str().unwrap_or_default();
        match (
            e["type"].as_str().unwrap_or_default(),
            data["state"].as_str(),
        ) {
            ("call.participant", Some("joined")) => {
                view.insert(user.to_owned());
            }
            ("call.participant", Some("left")) => {
                view.remove(user);
            }
            ("call.participant", Some("updated")) if user == w.mia.actor => break,
            ("call.left", _) => {
                view.remove(w.max.actor.as_str());
            }
            ("call.ended", _) => view.clear(),
            _ => {}
        }
    }
    let now = users(&w.snapshot(&w.max).await["participants"]);
    assert_eq!(now, BTreeSet::from([w.mia.actor.clone()]));
    assert_eq!(view, now, "max's view went stale: {heard:#?}");
}
