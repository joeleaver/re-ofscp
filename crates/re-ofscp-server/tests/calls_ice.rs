//! The ICE provider seam (§9.4 *ICE servers*, §9.9 *TURN*;
//! docs/decisions/0028): Cloudflare Realtime TURN against a local https
//! stand-in for its API, coturn shared-secret credentials, and both
//! providers' lists against the spec's `IceServer` schema.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::calls::{QUIET, World, error_for};
use common::groups::call;
use common::remote_peer::{RemotePeer, Reply};
use common::schema_value;
use ofscp_core::wire::{IceServer, SessionId};
use re_ofscp_server::calls::config::CallsConfig;
use re_ofscp_server::calls::ice::{IceError, IceProvider};
use re_ofscp_server::outbound::OutboundError;
use re_ofscp_server::outbound::service::{ServiceClient, ServiceConfig};
use serde_json::{Value, json};

const KEY_ID: &str = "0123abcd";
const TOKEN: &str = "cf-api-token-not-for-printing";
const MINT: &str = "/v1/turn/keys/0123abcd/credentials/generate-ice-servers";
const CRED: &str = "minted-credential-not-for-printing";

fn config(pairs: &[(&str, &str)]) -> CallsConfig {
    CallsConfig::from_lookup(&|k: &str| {
        pairs
            .iter()
            .find(|(pk, _)| *pk == k)
            .map(|(_, v)| (*v).to_owned())
    })
    .unwrap()
}

fn cloudflare_config() -> CallsConfig {
    config(&[
        ("CALLS_TURN_CLOUDFLARE_KEY_ID", KEY_ID),
        ("CALLS_TURN_CLOUDFLARE_API_TOKEN", TOKEN),
        ("CALLS_TURN_TTL", "3600"),
    ])
}

/// A client for `peer`, standing in for Cloudflare's origin, with `tweak`
/// applied to its settings.
fn stand_in(peer: &RemotePeer, tweak: impl FnOnce(&mut ServiceConfig)) -> ServiceClient {
    let mut service = ServiceConfig {
        extra_roots: vec![peer.ca_der.clone()],
        public_only: false,
        ..ServiceConfig::new()
    };
    tweak(&mut service);
    ServiceClient::new(&format!("https://localhost:{}", peer.port), &service).unwrap()
}

/// A Cloudflare provider pointed at `peer`, with `tweak` applied to the
/// client settings.
fn cloudflare(peer: &RemotePeer, tweak: impl FnOnce(&mut ServiceConfig)) -> IceProvider {
    let client = stand_in(peer, tweak);
    IceProvider::with_cloudflare_client(&cloudflare_config(), || Ok(client))
        .unwrap()
        .unwrap()
}

fn answer() -> Value {
    json!({
        "iceServers": [
            { "urls": ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:443"] },
            {
                "urls": [
                    "turn:turn.cloudflare.com:3478?transport=udp",
                    "turn:turn.cloudflare.com:3478?transport=tcp",
                    "turns:turn.cloudflare.com:443?transport=tcp"
                ],
                "username": "a1b2c3d4",
                "credential": CRED
            }
        ]
    })
}

fn session() -> SessionId {
    SessionId::new("sess_1").unwrap()
}

/// The spec's `IceServer` list, as `call-session.json` carries it.
fn assert_schema_valid(servers: &[IceServer]) {
    let validator = schema_value(json!({
        "$id": format!("{}test-ice-servers.json", common::SCHEMA_ID_BASE),
        "type": "array",
        "items": { "$ref": "./defs/common.json#/$defs/IceServer" }
    }));
    common::assert_valid(&validator, &serde_json::to_value(servers).unwrap());
}

/// Neither the API token nor a minted credential shows in `text`.
fn assert_secret_free(text: &str) {
    assert!(!text.contains(TOKEN), "{text}");
    assert!(!text.contains(CRED), "{text}");
}

#[tokio::test]
async fn cloudflare_mints_with_the_documented_request() {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(201, &answer()));
    let provider = cloudflare(&peer, |_| {});
    let servers = provider.ice_servers(&session(), 0).await.unwrap();

    assert_eq!(
        serde_json::to_value(&servers).unwrap(),
        answer()["iceServers"]
    );
    assert_schema_valid(&servers);

    let requests = peer.requests();
    assert_eq!(requests.len(), 1);
    let r = &requests[0];
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, MINT);
    assert_eq!(
        r.headers["authorization"].to_str().unwrap(),
        format!("Bearer {TOKEN}")
    );
    assert_eq!(r.headers["content-type"], "application/json");
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body, json!({ "ttl": 3600 }));

    assert_secret_free(&format!("{provider:?}"));
}

#[tokio::test]
async fn cloudflare_revokes_each_turn_credential_once() {
    let peer = RemotePeer::start().await;
    let revoke = "/v1/turn/keys/0123abcd/credentials/a1b2c3d4/revoke";
    peer.set(MINT, Reply::json(201, &answer()));
    peer.set(revoke, Reply::new(204, ""));
    let provider = cloudflare(&peer, |_| {});
    let mut servers = provider.ice_servers(&session(), 0).await.unwrap();
    servers.push(servers[1].clone());
    provider.revoke(&servers).await.unwrap();
    assert_eq!(peer.hits(revoke), 1);
    let r = peer.requests().pop().unwrap();
    assert_eq!(r.method, "POST");
    assert_eq!(
        r.headers["authorization"].to_str().unwrap(),
        format!("Bearer {TOKEN}")
    );
    assert!(r.body.is_empty());

    peer.set(revoke, Reply::new(500, ""));
    assert_eq!(provider.revoke(&servers).await, Err(IceError::Status(500)));
}

#[tokio::test]
async fn cloudflare_failures_are_errors_without_secrets() {
    let peer = RemotePeer::start().await;
    let provider = cloudflare(&peer, |_| {});
    for (status, body) in [
        (401, json!({ "error": TOKEN })),
        (500, answer()),
        (
            200,
            json!({ "iceServers": [{ "urls": "stun:stun.cloudflare.com" }] }),
        ),
        (
            201,
            json!({ "iceServers": [{ "urls": 7, "credential": CRED }] }),
        ),
    ] {
        peer.set(MINT, Reply::json(status, &body));
        let err = provider.ice_servers(&session(), 0).await.unwrap_err();
        assert_secret_free(&err.to_string());
        assert_secret_free(&format!("{err:?}"));
        if status >= 400 {
            assert_eq!(err, IceError::Status(status));
        }
    }
    peer.set(
        MINT,
        Reply::new(302, "").header("location", "https://evil.example/"),
    );
    assert_eq!(
        provider.ice_servers(&session(), 0).await,
        Err(IceError::Unreachable(OutboundError::Redirect(302)))
    );
}

#[tokio::test]
async fn cloudflare_answers_over_the_cap_fail() {
    let peer = RemotePeer::start().await;
    let provider = cloudflare(&peer, |c| c.max_body = 512);
    let big = Reply::new(201, vec![b' '; 513]).header("content-type", "application/json");
    for reply in [big.clone(), big.chunked()] {
        peer.set(MINT, reply);
        assert_eq!(
            provider.ice_servers(&session(), 0).await,
            Err(IceError::Unreachable(OutboundError::TooLarge(512)))
        );
    }
}

#[tokio::test]
async fn cloudflare_that_stalls_times_out() {
    let peer = RemotePeer::start().await;
    let provider = cloudflare(&peer, |c| c.timeout = Duration::from_millis(300));
    peer.set(
        MINT,
        Reply::json(201, &answer()).delayed(Duration::from_secs(5)),
    );
    let started = std::time::Instant::now();
    assert_eq!(
        provider.ice_servers(&session(), 0).await,
        Err(IceError::Unreachable(OutboundError::Timeout))
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn cloudflare_on_a_loopback_address_is_refused_by_default() {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(201, &answer()));
    let provider = cloudflare(&peer, |c| c.public_only = true);
    let err = provider.ice_servers(&session(), 0).await.unwrap_err();
    assert!(
        matches!(err, IceError::Unreachable(OutboundError::Refused(_))),
        "{err:?}"
    );
    assert_eq!(peer.total_hits(), 0);
}

/// When the ICE provider fails, `call.join` answers `service_unavailable`
/// and changes nothing: no call starts, nobody hears of one, and the joiner
/// holds no participation (0028, *ICE servers and TURN*; §9.3: a refusal
/// changes nothing).
#[tokio::test]
async fn a_join_whose_ice_servers_cannot_be_minted_changes_nothing() {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(500, &json!({ "error": TOKEN })));
    let w = World::cloudflare(KEY_ID, TOKEN, stand_in(&peer, |_| {})).await;
    let mut alice = w.watching(&w.alice, "10.0.9.1").await;
    let mut mia = w.connect(&w.mia, "10.0.9.2").await;

    let id = mia.command("call.join", w.join_data(json!({}))).await;
    let e = error_for(&mut mia, &id).await;
    assert_eq!(
        (&e["data"]["code"], &e["data"]["status"]),
        (&json!("service_unavailable"), &json!(503)),
        "{e}"
    );
    assert_secret_free(&e.to_string());
    assert_eq!(peer.hits(MINT), 1, "one mint, for the one join");
    assert!(
        alice.silent_for(QUIET).await,
        "a subscriber heard of a call"
    );
    assert!(
        mia.silent_for(QUIET).await,
        "the joiner got more than the error"
    );
    assert_eq!(w.snapshot(&w.max).await, json!({"state": "inactive"}));
    let (s, channel) = call(&w.env, Some(&w.max), "GET", &w.path(""), None).await;
    assert_eq!(s, StatusCode::OK, "{channel}");
    assert_eq!(channel["call"], json!({"state": "inactive"}), "{channel}");

    // Once Cloudflare answers, mia's join starts a new call that holds only
    // her: the refused join left nothing behind.
    peer.set(MINT, Reply::json(201, &answer()));
    let ack = w.join_call(&mut mia, json!({})).await;
    let participants = ack["data"]["call"]["participants"].as_array().unwrap();
    assert_eq!(participants.len(), 1, "{ack}");
    assert_eq!(participants[0]["user"], w.mia.actor.as_str());
    assert_eq!(
        serde_json::to_value(&ack["data"]["iceServers"]).unwrap(),
        answer()["iceServers"]
    );
    let started = alice.next_of("call.started").await;
    assert_eq!(started["data"]["call"]["id"], ack["data"]["call"]["id"]);
}

/// A join takes the actor's rate-limit token before it asks the ICE
/// provider for credentials, so a rate-limited actor costs Cloudflare
/// nothing (0028, *Rate limits*).
#[tokio::test]
async fn a_rate_limited_join_mints_nothing() {
    let peer = RemotePeer::start().await;
    peer.set(MINT, Reply::json(201, &answer()));
    let w = World::cloudflare(KEY_ID, TOKEN, stand_in(&peer, |_| {})).await;
    let mut mia = w.connect(&w.mia, "10.0.9.3").await;
    let ack = w.join_call(&mut mia, json!({})).await;
    let call_id = ack["data"]["call"]["id"].clone();
    assert_eq!(peer.hits(MINT), 1, "one mint, for the one join");

    // Spend mia's bucket on updates, which mint nothing, then join. The
    // bucket refills on the real clock, so a slow runner may let the join
    // through; then spend it again. What matters is that a join refused as
    // rate-limited never minted.
    let mut mints = peer.hits(MINT);
    for attempt in 0.. {
        assert!(attempt < 5, "a join was never rate-limited");
        let mut spent = false;
        for i in 0..12 {
            let id = mia
                .command("call.update", json!({"call": call_id, "muted": i % 2 == 0}))
                .await;
            let e = mia.next_of_any(&["call.updated", "error"]).await;
            assert_eq!(e["correlationId"], id);
            if e["type"] == "error" {
                assert_eq!(e["data"]["code"], "too_many_requests", "{e}");
                spent = true;
                break;
            }
        }
        assert!(spent, "the bucket ran out");

        let id = mia.command("call.join", w.join_data(json!({}))).await;
        let reply = mia.next_of_any(&["call.joined", "error"]).await;
        assert_eq!(reply["correlationId"], id);
        if reply["type"] == "error" {
            assert_eq!(reply["data"]["code"], "too_many_requests", "{reply}");
            assert_eq!(peer.hits(MINT), mints, "the refused join minted");
            break;
        }
        // A refilled token let the join through: it minted once.
        mints = peer.hits(MINT);
    }
}

#[tokio::test]
async fn coturn_lists_validate_and_need_no_network() {
    let c = config(&[
        ("CALLS_TURN_COTURN_SECRET", "coturn-shared-secret-xyz"),
        (
            "CALLS_TURN_COTURN_URLS",
            "turn:turn.example.com:3478?transport=udp,turns:turn.example.com:443?transport=tcp",
        ),
    ]);
    let provider = IceProvider::from_config(&c).unwrap().unwrap();
    let servers = provider.ice_servers(&session(), 1_000).await.unwrap();
    assert_schema_valid(&servers);
    assert_eq!(servers[0].username.as_deref(), Some("15400:sess_1"));
    provider.revoke(&servers).await.unwrap();
    assert!(!format!("{provider:?}").contains("coturn-shared-secret-xyz"));
}

#[test]
fn no_provider_configured_builds_none() {
    assert!(IceProvider::from_config(&config(&[])).unwrap().is_none());
}
