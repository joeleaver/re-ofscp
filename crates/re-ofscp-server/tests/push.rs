//! The Web Push endpoints (spec §10.3; docs/decisions/0024), on a real
//! rhypedb-server.

mod common;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::accounts::restarted_with;
use common::groups::{Env, Party, env_with_remotes, local, remote};
use common::messages::{assert_problem, call, raw};
use common::push::{
    Browser, OTHER_VAPID_KEY, PUBLIC_KEY, PushCast, SUBSCRIBE, UNSUBSCRIBE, VAPID_PRIVATE_KEY,
    quick,
};
use common::remote_peer::RemotePeer;
use common::ws::{allowing_nobody, denying};
use common::{assert_valid, schema};
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use re_ofscp_server::db::Ql;
use re_ofscp_server::federation::FederationPolicy;
use re_ofscp_server::outbound::{OutboundClient, OutboundConfig};
use re_ofscp_server::push::queue::Limits;
use re_ofscp_types::Authority;
use serde_json::{Value, json};

/// `(id, owner)` of every stored subscription.
async fn rows(env: &Env) -> Vec<(String, String)> {
    #[derive(serde::Deserialize)]
    struct Row {
        id: String,
        owner: String,
    }
    let q = Ql::new("PushSubscription.limit(100)");
    let rows = env.state.db.fetch::<Row>(&q).await.unwrap();
    rows.into_iter()
        .map(|r| (r.data.id, r.data.owner))
        .collect()
}

async fn post(env: &Env, by: &Party, path: &str, body: Value) -> (StatusCode, Value) {
    call(env, Some(by), "POST", path, Some(body)).await
}

#[tokio::test]
async fn the_public_key_is_the_secrets_and_outlives_a_restart() {
    let p = PushCast::new().await;
    let env = &p.cast.env;
    let secret = base64::engine::general_purpose::STANDARD
        .decode(VAPID_PRIVATE_KEY)
        .unwrap();
    let point = p256::SecretKey::from_slice(&secret)
        .unwrap()
        .public_key()
        .to_encoded_point(false);
    let want = json!({ "publicKey": B64.encode(point.as_bytes()) });
    // The signature is optional.
    for by in [None, Some(&p.cast.alice)] {
        let (s, b) = call(env, by, "GET", PUBLIC_KEY, None).await;
        assert_eq!((s, &b), (StatusCode::OK, &want));
        assert_valid(&schema("push-public-key-response.json"), &b);
    }
    let again = restarted_with(env, Some(VAPID_PRIVATE_KEY), None, Vec::new()).await;
    assert_eq!(
        again.push.as_ref().unwrap().public_key(),
        want["publicKey"].as_str().unwrap()
    );
}

#[tokio::test]
async fn without_a_key_there_is_no_push_and_everything_else_works() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    assert!(env.state.push.is_none());
    let body = Browser::new("push.example", "/a").body();
    for by in [None, Some(&alice)] {
        for (method, path, body) in [
            ("GET", PUBLIC_KEY, None),
            ("POST", SUBSCRIBE, Some(body.clone())),
            (
                "POST",
                UNSUBSCRIBE,
                Some(json!({"endpoint": "https://push.example/a"})),
            ),
        ] {
            let (s, b) = call(&env, by, method, path, body).await;
            assert_problem(s, StatusCode::NOT_FOUND, &b);
        }
    }
    let (s, _) = call(&env, Some(&alice), "GET", "/api/me/notifications", None).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn subscribing_needs_a_local_signature() {
    let outsider = remote("alice", "b.example");
    let p = PushCast::new().await;
    let browser = Browser::at(&p.peer, "/sub/a");
    for path in [SUBSCRIBE, UNSUBSCRIBE] {
        let (s, b) = call(&p.cast.env, None, "POST", path, Some(browser.body())).await;
        assert_problem(s, StatusCode::UNAUTHORIZED, &b);
    }
    // A remote actor of the same handle gets nowhere near alice's rows.
    let env = common::accounts::env_with(common::accounts::EnvOptions {
        vapid: Some(VAPID_PRIVATE_KEY),
        remote: Some(re_ofscp_server::signing::StaticKeys::default().with(
            outsider.id(),
            &outsider.key_id,
            outsider.key.verifying_key(),
        )),
        ..Default::default()
    })
    .await;
    local(&env, "alice").await;
    for path in [SUBSCRIBE, UNSUBSCRIBE] {
        // Refused before the body is read.
        for body in [browser.body(), json!("nonsense")] {
            let (s, b) = post(&env, &outsider, path, body).await;
            assert_problem(s, StatusCode::FORBIDDEN, &b);
            // Not a policy refusal, so never `federation_denied` (§8).
            assert_eq!(b["errorCode"], "forbidden", "{b}");
        }
    }
    assert!(rows(&env).await.is_empty());
}

#[tokio::test]
async fn an_endpoint_is_one_subscription_bound_to_whoever_last_had_its_secret() {
    let p = PushCast::new().await;
    let (env, alice, bob) = (&p.cast.env, &p.cast.alice, &p.cast.bob);
    let mut browser = Browser::at(&p.peer, "/sub/a");
    let id = browser.subscribe(env, alice).await;
    assert!(id.starts_with("psh_"));
    assert_eq!(browser.subscribe(env, alice).await, id);
    // Another spelling of the endpoint is the same endpoint.
    browser.endpoint = browser
        .endpoint
        .replace("https://localhost", "https://LOCALHOST");
    assert_eq!(browser.subscribe(env, alice).await, id);
    assert_eq!(rows(env).await, [(id.clone(), alice.actor.clone())]);
    // Rebinding, with the same secret: it is bob's now, and no longer alice's.
    let rebound = browser.subscribe(env, bob).await;
    assert_eq!(rows(env).await, [(rebound.clone(), bob.actor.clone())]);
    // So alice's unsubscribe removes nothing, and says nothing.
    browser.unsubscribe(env, alice).await;
    assert_eq!(rows(env).await, [(rebound, bob.actor.clone())]);
    browser.unsubscribe(env, bob).await;
    assert!(rows(env).await.is_empty());
    browser.unsubscribe(env, bob).await;
}

#[tokio::test]
async fn a_user_keeps_the_newest_eight() {
    let p = PushCast::new().await;
    let (env, alice) = (&p.cast.env, &p.cast.alice);
    let bobs = p.browser(&p.cast.bob, "/sub/bob").await;
    let mut ids = Vec::new();
    // All at one moment of the (test's) clock, and still in order.
    for i in 0..10 {
        ids.push(
            Browser::at(&p.peer, &format!("/sub/{i}"))
                .subscribe(env, alice)
                .await,
        );
    }
    let mut kept: Vec<String> = rows(env)
        .await
        .into_iter()
        .filter(|(_, owner)| *owner == alice.actor)
        .map(|(id, _)| id)
        .collect();
    kept.sort();
    let mut want = ids[2..].to_vec();
    want.sort();
    assert_eq!(kept, want);
    assert_eq!(rows(env).await.len(), 9);
    bobs.unsubscribe(env, &p.cast.bob).await;
}

#[tokio::test]
async fn racing_subscribes_of_one_endpoint_leave_one_row() {
    let p = PushCast::new().await;
    let env = &p.cast.env;
    let browser = Browser::at(&p.peer, "/sub/a");
    let subs = [&p.cast.alice, &p.cast.bob, &p.cast.carol].map(|by| browser.subscribe(env, by));
    let ids = futures_util::future::join_all(subs).await;
    let stored = rows(env).await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert!(ids.contains(&stored[0].0));
}

#[tokio::test]
async fn what_is_refused_stores_nothing() {
    let p = PushCast::new().await;
    let (env, alice) = (&p.cast.env, &p.cast.alice);
    let good = Browser::at(&p.peer, "/sub/a").body();
    let with = |pointer: &str, v: Value| {
        let mut b = good.clone();
        *b.pointer_mut(pointer).unwrap() = v;
        b
    };
    let port = p.peer.port;
    let bodies = [
        json!([]),
        json!({}),
        json!({"endpoint": good["endpoint"]}),
        with("/keys/p256dh", json!("AAAA")),
        with("/keys/auth", json!("AAAA")),
        with("/keys", json!("x")),
        with("/endpoint", json!(7)),
        with("/endpoint", json!("http://push.example/a")),
        with("/endpoint", json!("https://user:pw@push.example/a")),
        with("/endpoint", json!("https://push.example/a#b")),
        with("/endpoint", json!("not a url")),
        with(
            "/endpoint",
            json!(format!("https://push.example/{}", "x".repeat(2048))),
        ),
        // Ourselves, and addresses no push service has.
        with("/endpoint", json!("https://providera.com/api/x")),
        with("/endpoint", json!("https://ProviderA.com:443/api/x")),
        with("/endpoint", json!(format!("https://127.0.0.2:{port}/a"))),
        with("/endpoint", json!("https://169.254.169.254/latest")),
        with("/endpoint", json!("https://10.0.0.1/a")),
        with("/endpoint", json!("https://2130706433/a")),
        with("/endpoint", json!("https://[::1]/a")),
    ];
    for body in bodies {
        let (s, b) = post(env, alice, SUBSCRIBE, body.clone()).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &b);
        let detail = b["detail"].as_str().unwrap_or_default();
        assert!(!detail.contains("push.example"), "{detail}");
    }
    let (s, b) = raw(env, Some(alice), "POST", SUBSCRIBE, "{").await;
    assert_problem(s, StatusCode::BAD_REQUEST, &b);
    let (s, b) = post(
        env,
        alice,
        UNSUBSCRIBE,
        json!({"endpoint": "http://x.example/"}),
    )
    .await;
    assert_problem(s, StatusCode::BAD_REQUEST, &b);
    let mut huge = good.clone();
    huge["pad"] = json!("x".repeat(9000));
    let (s, b) = post(env, alice, SUBSCRIBE, huge).await;
    assert_problem(s, StatusCode::PAYLOAD_TOO_LARGE, &b);
    assert!(rows(env).await.is_empty());
    assert_eq!(p.peer.total_hits(), 0);
    // Extension members are fine.
    let mut extended = good.clone();
    extended["expirationTime"] = Value::Null;
    let (s, b) = post(env, alice, SUBSCRIBE, extended).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

#[tokio::test]
async fn the_federation_policy_covers_endpoints() {
    let p = PushCast::new().await;
    let (env, alice) = (&p.cast.env, &p.cast.alice);
    let policy = env.state.federation.policy();
    policy.install(denying(&p.peer.authority()));
    let mut browser = Browser::at(&p.peer, "/sub/a");
    for host in ["localhost", "LOCALHOST"] {
        browser.endpoint = format!("https://{host}:{}/sub/a", p.peer.port);
        let (s, b) = post(env, alice, SUBSCRIBE, browser.body()).await;
        assert_problem(s, StatusCode::FORBIDDEN, &b);
        assert_eq!(b["errorCode"], "federation_denied", "{b}");
    }
    // So is an address we would never connect to, though it is not allowed.
    policy.install(allowing_nobody());
    let body = Browser::new("10.0.0.1", "/a").body();
    let (s, b) = post(env, alice, SUBSCRIBE, body).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &b);
    policy.install(denying(&p.peer.authority()));
    // A bad body is `400` whatever the policy says.
    let mut body = browser.body();
    body["keys"]["auth"] = json!("AAAA");
    let (s, b) = post(env, alice, SUBSCRIBE, body).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &b);
    assert!(rows(env).await.is_empty());
}

#[tokio::test]
async fn while_the_policy_is_unknown_subscribing_waits() {
    let domain = Authority::parse_canonical("providera.com").unwrap();
    let client = OutboundClient::new(&OutboundConfig::new(
        Vec::new(),
        std::sync::Arc::new(FederationPolicy::unloaded_for(domain)),
    ))
    .unwrap();
    let env = common::accounts::env_with(common::accounts::EnvOptions {
        vapid: Some(VAPID_PRIVATE_KEY),
        outbound: Some(std::sync::Arc::new(client)),
        no_federation: true,
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let (s, b) = post(
        &env,
        &alice,
        SUBSCRIBE,
        Browser::new("push.example", "/a").body(),
    )
    .await;
    assert_problem(s, StatusCode::SERVICE_UNAVAILABLE, &b);
}

#[tokio::test]
async fn subscribing_is_rate_limited_per_user() {
    let p = PushCast::new().await;
    let (env, alice) = (&p.cast.env, &p.cast.alice);
    let browser = Browser::at(&p.peer, "/sub/a");
    for _ in 0..20 {
        browser.subscribe(env, alice).await;
    }
    let (s, b) = post(env, alice, SUBSCRIBE, browser.body()).await;
    assert_problem(s, StatusCode::TOO_MANY_REQUESTS, &b);
    browser.subscribe(env, &p.cast.bob).await;
}

#[tokio::test]
async fn a_changed_key_leaves_old_subscriptions_alone() {
    let peer = RemotePeer::start().await;
    let hosts = peer.authorities();
    let p = PushCast::through(peer, hosts, quick(), Limits::default()).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let env = &p.cast.env;
    let state = restarted_with(
        env,
        Some(OTHER_VAPID_KEY),
        Some(std::sync::Arc::new(p.peer.allowed_client())),
        p.peer.authorities(),
    )
    .await;
    let push = state.push.as_ref().unwrap();
    let job = re_ofscp_server::push::Job {
        owner: p.cast.bob.id(),
        kind: "mention",
        channel_id: p.cast.chan.c.clone(),
        group_id: p.cast.chan.g.clone(),
        message_id: common::groups::id(
            &common::messages::post(
                env,
                &p.cast.alice,
                &p.cast.chan,
                common::messages::text("hi"),
            )
            .await,
        ),
    };
    push.offer(job.clone());
    push.flush().await;
    assert!(browser.received(&p.peer).is_empty());
    // The same job goes out under the key it was subscribed with.
    p.push().offer(job);
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
}
