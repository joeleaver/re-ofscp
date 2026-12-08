//! The known-providers list (spec §8.6; docs/decisions/0034) against a
//! real rhypedb-server: `GET /api/providers` and its `403`, learning peers
//! from verified remote signers, the federation policy keeping denied
//! peers out, and admin curation with its audit entries.

mod common;

use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::accounts::{Env, EnvOptions, env_with, get};
use common::admin::*;
use common::harness::{new_key, send as send_signed, signed};
use common::{assert_valid, schema};
use ed25519_dalek::SigningKey;
use re_ofscp_server::federation::{FederationPolicy, Snapshot};
use re_ofscp_server::peers::{KnownProviders, MAX_FEDERATED_PER_GROUP, Recorded};
use re_ofscp_server::signing::{PeerSink, StaticKeys, SystemClock};
use re_ofscp_types::{Actor, Authority};
use serde_json::{Value, json};

const TIMESTAMP: &str = "2026-01-01T12:00:00Z";

/// Remote users the provider resolves keys for: `(actor, key)`.
fn remotes(actors: &[&str]) -> (StaticKeys, Vec<(String, SigningKey)>) {
    let mut keys = StaticKeys::default();
    let mut out = Vec::new();
    for a in actors {
        let key = new_key();
        keys = keys.with(
            Actor::parse_canonical(a).unwrap(),
            "dk_1",
            key.verifying_key(),
        );
        out.push(((*a).to_owned(), key));
    }
    (keys, out)
}

async fn shared_env(remote: StaticKeys) -> Env {
    env_with(EnvOptions {
        remote: Some(remote),
        share_known_providers: true,
        ..Default::default()
    })
    .await
}

/// A signed `GET /api/tiers` from `actor`: its status.
async fn sign_in_from(env: &Env, actor: &str, key: &SigningKey) -> StatusCode {
    let req = signed(key, actor, "dk_1", "GET", "/api/tiers", "", TIMESTAMP);
    send_signed(&env.app, req).await.0
}

/// Wait until the list holds `domain` (it is written in the background).
async fn wait_for_peer(env: &Env, domain: &str) {
    let domain = Authority::parse_canonical(domain).unwrap();
    for _ in 0..200 {
        let all = env.state.peers.all().await.unwrap();
        if all.iter().any(|(p, _)| p.domain == domain) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{domain} was never recorded");
}

async fn providers(env: &Env) -> (StatusCode, Value) {
    let (s, j, _, _) = send_signed(&env.app, get("/api/providers")).await;
    (s, j)
}

fn domains(listing: &Value) -> Vec<String> {
    listing["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["domain"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn an_unshared_list_is_403_and_advertised_as_unshared() {
    let env = env_with(EnvOptions::default()).await;
    let (s, j) = providers(&env).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{j}");
    assert_eq!(j["status"], 403);
    let (_, doc, _, _) = send_signed(&env.app, get("/.well-known/ofscp-provider")).await;
    assert_eq!(
        doc["capabilities"]["discovery"]["sharesKnownProviders"],
        false
    );
}

#[tokio::test]
async fn verified_remote_signers_teach_the_list_their_providers() {
    let (keys, parties) = remotes(&["bob@peer.example", "carol@other.example"]);
    let env = shared_env(keys).await;
    let (_, doc, _, _) = send_signed(&env.app, get("/.well-known/ofscp-provider")).await;
    assert_eq!(
        doc["capabilities"]["discovery"]["sharesKnownProviders"],
        true
    );

    let (s, j) = providers(&env).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_eq!(j, json!({"providers": [], "metadata": []}));

    for (actor, key) in &parties {
        assert_eq!(sign_in_from(&env, actor, key).await, StatusCode::OK);
    }
    wait_for_peer(&env, "peer.example").await;
    wait_for_peer(&env, "other.example").await;

    let (s, j) = providers(&env).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert_valid(&schema("providers-response.json"), &j);
    assert_eq!(domains(&j), ["other.example", "peer.example"]);
    assert_eq!(j["providers"][0]["addedAt"], TIMESTAMP);
    assert!(j["providers"][0].get("name").is_none(), "{j}");

    // A forged signature teaches nothing.
    let forged = signed(
        &new_key(),
        "mallory@forged.example",
        "dk_1",
        "GET",
        "/api/tiers",
        "",
        TIMESTAMP,
    );
    assert_eq!(
        send_signed(&env.app, forged).await.0,
        StatusCode::UNAUTHORIZED
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, j) = providers(&env).await;
    assert_eq!(domains(&j), ["other.example", "peer.example"]);
}

#[tokio::test]
async fn denied_peers_are_never_recorded_or_listed() {
    let (keys, parties) = remotes(&["bob@peer.example", "eve@evil.example"]);
    let env = shared_env(keys).await;
    let root = owner(&env).await;
    let (bob, bob_key) = &parties[0];
    let (eve, eve_key) = &parties[1];

    // Learned, then denied: kept, but no longer listed.
    assert_eq!(sign_in_from(&env, bob, bob_key).await, StatusCode::OK);
    wait_for_peer(&env, "peer.example").await;
    let mode = json!({"mode": "denylist"});
    let res = call(
        &env,
        Method::PUT,
        "/api/admin/federation/mode",
        Some(mode),
        &root,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);
    for value in ["peer.example", "evil.example"] {
        let rule = json!({"list": "deny", "scope": "domain", "value": value});
        let res = call(
            &env,
            Method::POST,
            "/api/admin/federation/rules",
            Some(rule),
            &root,
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);
    }
    let (_, j) = providers(&env).await;
    assert_eq!(domains(&j), Vec::<String>::new());
    let res = call(&env, Method::GET, "/api/admin/known-providers", None, &root).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(res.json["providers"][0]["domain"], "peer.example");
    assert_eq!(res.json["providers"][0]["denied"], true);

    // A denied signer is refused, and never recorded.
    assert_eq!(
        sign_in_from(&env, eve, eve_key).await,
        StatusCode::FORBIDDEN
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let all = env.state.peers.all().await.unwrap();
    assert_eq!(all.len(), 1, "{all:?}");

    // Nor can an admin add one.
    let add = json!({"domain": "evil.example"});
    let res = call(
        &env,
        Method::POST,
        "/api/admin/known-providers",
        Some(add),
        &root,
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.json);
}

#[tokio::test]
async fn admins_curate_the_list_and_every_change_is_audited() {
    let (keys, parties) = remotes(&["bob@peer.example"]);
    let env = shared_env(keys).await;
    let root = owner(&env).await;
    let ops = admin_with_role(&env, &root, "ops", "operator").await;
    let viewer = admin_with_role(&env, &root, "viewer", "read_only").await;
    let path = "/api/admin/known-providers";

    let res = call(&env, Method::GET, path, None, &viewer).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(
        res.json,
        json!({"shared": true, "capacity": 1000, "providers": []})
    );

    // read_only cannot add.
    let add = json!({"domain": "Friends.Example", "name": "Friends", "note": "met at a meetup"});
    let res = call(&env, Method::POST, path, Some(add.clone()), &viewer).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    let res = call(&env, Method::POST, path, Some(add.clone()), &ops).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);
    assert_eq!(res.json["domain"], "friends.example");
    assert_eq!(res.json["source"], "manual");
    assert_eq!(res.json["name"], "Friends");
    assert_eq!(res.json["addedBy"], "ops");
    assert_eq!(res.json["denied"], false);
    let res = call(&env, Method::POST, path, Some(add), &ops).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.json);

    // Bad requests.
    for bad in [
        json!({"domain": "not a domain"}),
        json!({"domain": "providera.com"}),
        json!({"domain": "x.example", "name": "a".repeat(101)}),
        json!({"domain": "x.example", "note": "line\nbreak"}),
    ] {
        let res = call(&env, Method::POST, path, Some(bad.clone()), &ops).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}: {}", res.json);
    }

    // A federated entry is pinned by adding it.
    let (bob, key) = &parties[0];
    assert_eq!(sign_in_from(&env, bob, key).await, StatusCode::OK);
    wait_for_peer(&env, "peer.example").await;
    let pin = json!({"domain": "peer.example"});
    let res = call(&env, Method::POST, path, Some(pin), &ops).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(res.json["source"], "manual");

    // The public listing shows names, never notes.
    let (_, j) = providers(&env).await;
    assert_valid(&schema("providers-response.json"), &j);
    assert_eq!(domains(&j), ["friends.example", "peer.example"]);
    assert_eq!(j["providers"][0]["name"], "Friends");
    assert!(j["providers"][0].get("note").is_none());

    let res = call(
        &env,
        Method::DELETE,
        &format!("{path}/friends.example"),
        None,
        &viewer,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = call(
        &env,
        Method::DELETE,
        &format!("{path}/friends.example"),
        None,
        &ops,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);
    // Audited under the canonical domain, however the path spells it.
    let res = call(
        &env,
        Method::DELETE,
        &format!("{path}/Friends.Example"),
        None,
        &ops,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.json);

    let entries = audit(&env, &root).await;
    let has = |action: &str, outcome: &str, target: &str, admin: &str| {
        entries.iter().any(|e| {
            e["action"] == action
                && e["outcome"] == outcome
                && e["target"] == target
                && e["admin"] == admin
        })
    };
    assert!(
        has("known_provider.add", "ok", "friends.example", "ops"),
        "{entries:#?}"
    );
    assert!(has(
        "known_provider.add",
        "failed",
        "friends.example",
        "ops"
    ));
    assert!(has(
        "known_provider.add",
        "denied",
        "friends.example",
        "viewer"
    ));
    assert!(has("known_provider.add", "ok", "peer.example", "ops"));
    assert!(has("known_provider.remove", "ok", "friends.example", "ops"));
    assert!(has(
        "known_provider.remove",
        "failed",
        "friends.example",
        "ops"
    ));
    assert!(has(
        "known_provider.remove",
        "denied",
        "friends.example",
        "viewer"
    ));
}

#[tokio::test]
async fn one_registrable_domain_holds_a_bounded_share_of_the_list() {
    let env = shared_env(StaticKeys::default()).await;
    let peers = &env.state.peers;
    let at = |d: &str| Authority::parse_canonical(d).unwrap();
    assert_eq!(
        peers.record(&at("peer.example"), 1).await.unwrap(),
        Recorded::Written
    );
    // Wildcard DNS: as many signing domains as anyone likes under one name.
    let minted = MAX_FEDERATED_PER_GROUP + 5;
    for i in 0..minted {
        let domain = at(&format!("n{i:02}.wild.example"));
        let now = 10 + i as i64;
        assert_eq!(peers.record(&domain, now).await.unwrap(), Recorded::Written);
    }
    let all: Vec<String> = peers
        .all()
        .await
        .unwrap()
        .into_iter()
        .map(|(p, _)| p.domain.to_string())
        .collect();
    let wild: Vec<&String> = all
        .iter()
        .filter(|d| d.ends_with(".wild.example"))
        .collect();
    assert_eq!(wild.len(), MAX_FEDERATED_PER_GROUP, "{all:?}");
    // The group's own entries seen longest ago made way; the other
    // provider was never touched.
    assert!(all.contains(&"peer.example".to_owned()), "{all:?}");
    assert!(!all.contains(&"n00.wild.example".to_owned()), "{all:?}");
    assert!(
        all.contains(&format!("n{:02}.wild.example", minted - 1)),
        "{all:?}"
    );
}

#[tokio::test]
async fn a_signer_seen_before_the_policy_loads_is_recorded_once_it_has() {
    let env = shared_env(StaticKeys::default()).await;
    let policy = std::sync::Arc::new(FederationPolicy::unloaded());
    let own = Authority::parse_canonical("providera.com").unwrap();
    let list = KnownProviders::new(
        env.state.db.clone(),
        policy.clone(),
        own,
        std::sync::Arc::new(SystemClock),
    );
    let peer = Authority::parse_canonical("peer.example").unwrap();
    list.verified(&peer);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(list.all().await.unwrap().is_empty());

    // Not suppressed for an hour: the next verification records it.
    policy.install(Snapshot::default());
    list.verified(&peer);
    for _ in 0..200 {
        if list
            .all()
            .await
            .unwrap()
            .iter()
            .any(|(p, _)| p.domain == peer)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{peer} was never recorded");
}
