//! The bounds on JSON texts (docs/decisions/0025) on the routes that keep
//! only typed members of their bodies: the same rule on every one.

mod common;

use axum::http::{Method, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::accounts::{self, SETUP_TOKEN, create, env, post_json};
use common::admin::{self, owner};
use common::groups::{env_with_remotes, local};
use common::harness::{new_key, send};
use common::json_text::{MAX_DEPTH, Template, nested};
use common::messages::{assert_problem, post, public_channel, raw, text};
use common::push::{Browser, PushCast, SUBSCRIBE, UNSUBSCRIBE};
use re_ofscp_server::discovery::DM_CONSENT;
use serde_json::{Value, json};

const BAD: StatusCode = StatusCode::BAD_REQUEST;

/// Whether `p` says that a body was refused for a bound.
fn names_a_bound(p: &Value) -> bool {
    let detail = p["detail"].as_str().unwrap_or_default();
    detail.contains("nested") || detail.contains("reserved")
}

#[tokio::test]
async fn signed_bodies_are_bounded() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    common::groups::join(&env, &chan.g, &bob, "member").await;
    let m = post(&env, &alice, &chan, text("hi")).await;
    let m = m["id"].as_str().unwrap();
    let group = format!("/api/groups/{}", chan.g);
    let member = format!("{group}/members/bob@providera.com");
    let pointer = format!(
        "/api/me/groups/{}",
        format!("https://remote.example{group}")
            .replace(':', "%3A")
            .replace('/', "%2F")
    );
    let marker = format!(r#""markers":[{{"scopeId":"{}","#, chan.c);
    let marker = format!(r#"{{{marker}"lastReadMessageId":"{m}","x":@}}]}}"#);
    let setting = format!(
        r#""scopeType":"channel","scopeId":"{}","mode":"all","#,
        chan.c
    );
    let cases = [
        ("PUT", chan.reaction(m, "up"), Template::extra("")),
        ("POST", format!("{group}/invites"), Template::extra("")),
        (
            "PATCH",
            format!("{member}/display-name"),
            Template::extra(r#""displayNameOverride":"Al","#),
        ),
        ("PATCH", member, Template::extra(r#""role":"admin","#)),
        ("PUT", pointer, Template::extra("")),
        (
            "POST",
            "/api/me/follows".to_owned(),
            Template::extra(&format!(r#""channel":"{}","#, chan.c)),
        ),
        (
            "PATCH",
            "/api/me/read-markers".to_owned(),
            Template::new(&marker, 3),
        ),
        (
            "POST",
            "/api/me/notifications/seen".to_owned(),
            Template::extra(""),
        ),
        (
            "POST",
            "/api/me/notifications/read".to_owned(),
            Template::extra(""),
        ),
        (
            "PUT",
            "/api/me/notification-settings".to_owned(),
            Template::extra(&setting),
        ),
        (
            "POST",
            "/api/me/contacts".to_owned(),
            Template::extra(r#""user":"bob\u0040providera.com","#),
        ),
        (
            "POST",
            "/api/federation/contacts".to_owned(),
            Template::extra(
                r#""action":"request","from":"alice\u0040providera.com","to":"bob\u0040providera.com","#,
            ),
        ),
        (
            "PUT",
            "/api/me/dm-settings".to_owned(),
            Template::extra(r#""allow":"contacts","others":"refuse","#),
        ),
    ];
    let mut wrong = Vec::new();
    // The DM-settings route is mounted only while DM consent is served.
    let served = |path: &str| DM_CONSENT || path != "/api/me/dm-settings";
    for (method, path, t) in cases.iter().filter(|(_, path, _)| served(path)) {
        for body in t.refused() {
            let (s, p) = raw(&env, Some(&alice), method, path, &body).await;
            if s != BAD || !names_a_bound(&p) {
                wrong.push(format!("{method} {path} {body:.160}: {s} {p}"));
            }
        }
        for value in t.accepted_values() {
            let (s, p) = raw(&env, Some(&alice), method, path, t.with(&value)).await;
            if !s.is_success() {
                wrong.push(format!("{method} {path}, within the bounds: {s} {p}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn push_subscriptions_are_bounded() {
    let p = PushCast::new().await;
    let alice = Some(&p.cast.alice);
    let browser = Browser::new("push.example", "/keys").body();
    for path in [SUBSCRIBE, UNSUBSCRIBE] {
        let mut t = Template::extra("");
        t.text = browser.to_string();
        t.text.insert_str(1, r#""x":@,"#);
        for body in t.refused() {
            let (s, j) = raw(&p.cast.env, alice, "POST", path, &body).await;
            assert_problem(s, BAD, &j);
        }
        for value in t.accepted_values() {
            let (s, j) = raw(&p.cast.env, alice, "POST", path, t.with(&value)).await;
            assert!(s.is_success(), "{path}: {s} {j}");
        }
    }
}

/// `body` with a member past the depth bound.
fn too_deep(mut body: Value) -> Value {
    body["x"] = serde_json::from_str(&nested(MAX_DEPTH)).unwrap();
    body
}

#[tokio::test]
async fn account_bodies_are_bounded() {
    let env = env().await;
    create(&env, "alice", "alice password").await;
    let (_, j, _) = accounts::login(&env, "alice", "alice password", "203.0.113.1").await;
    let token = j["bootstrap_token"].as_str().unwrap().to_owned();
    let public_key = B64.encode(new_key().verifying_key().to_bytes());
    for (path, body) in [
        (
            "/api/auth/login",
            json!({"handle": "alice", "password": "alice password"}),
        ),
        (
            "/api/auth/device-keys",
            json!({"public_key": public_key, "algorithm": "Ed25519"}),
        ),
        (
            "/api/auth/register",
            json!({"handle": "bob", "password": "bob password 1", "displayName": "Bob"}),
        ),
    ] {
        let mut req = post_json(path, too_deep(body), "203.0.113.2");
        let bearer = format!("Bearer {token}").parse().unwrap();
        req.headers_mut().insert(header::AUTHORIZATION, bearer);
        let (s, p, _, _) = send(&env.app, req).await;
        assert_problem(s, BAD, &p);
        assert!(names_a_bound(&p), "{path}: {p}");
    }
}

#[tokio::test]
async fn admin_bodies_are_bounded() {
    let env = env().await;
    let password = "owner password 1";
    for (path, body) in [
        (
            "/api/admin/setup",
            json!({"setupToken": SETUP_TOKEN, "username": "x", "password": password}),
        ),
        (
            "/api/admin/login",
            json!({"username": "x", "password": password}),
        ),
    ] {
        let req = admin::request(Method::POST, path, Some(too_deep(body)), None);
        let res = admin::send(&env, req).await;
        assert_eq!(res.status, BAD, "{path}: {}", res.json);
        assert!(names_a_bound(&res.json), "{path}: {}", res.json);
    }
    let root = owner(&env).await;
    let rule = json!({"list": "deny", "scope": "domain", "value": "evil.example"});
    for (method, path, body) in [
        (
            Method::POST,
            "/api/admin/admins",
            json!({"username": "ops", "password": password, "role": "operator"}),
        ),
        (
            Method::PATCH,
            "/api/admin/admins/root",
            json!({"role": "owner"}),
        ),
        (
            Method::POST,
            "/api/admin/accounts",
            json!({"handle": "bob", "displayName": "Bob", "password": "bob password"}),
        ),
        (
            Method::POST,
            "/api/admin/invites",
            json!({"handle": "carol", "ttlSecs": 3600}),
        ),
        (
            Method::PUT,
            "/api/admin/federation/mode",
            json!({"mode": "denylist"}),
        ),
        (Method::POST, "/api/admin/federation/rules", rule),
        (
            Method::POST,
            "/api/admin/totp/confirm",
            json!({"code": "000000"}),
        ),
        (
            Method::POST,
            "/api/admin/password",
            json!({"currentPassword": password, "newPassword": "owner password 2"}),
        ),
    ] {
        let body = Some(too_deep(body));
        let res = admin::call(&env, method.clone(), path, body, &root).await;
        assert_eq!(res.status, BAD, "{method} {path}: {}", res.json);
        assert!(names_a_bound(&res.json), "{method} {path}: {}", res.json);
    }
}
