//! Request bodies are JSON objects in UTF-8, on every kind of route
//! (docs/decisions/0020 *Optional request bodies*). Every case is refused
//! for its shape alone: the same request as an object, or without the
//! offending bytes, is accepted.

mod common;

use axum::http::{Method, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::accounts::{self, SETUP_TOKEN, create, env, post_json};
use common::admin::{self, call as admin_call, code, owner, sign_in};
use common::groups::{create_group, env_with_remotes, id, local};
use common::harness::{new_key, send};
use common::members::group_with_policy;
use common::messages::{
    Chan, assert_problem, call, group_and_channel, post, public_channel, raw, text,
};
use common::push::{Browser, PushCast, SUBSCRIBE};
use serde_json::{Value, json};

const BAD: StatusCode = StatusCode::BAD_REQUEST;

#[tokio::test]
async fn device_key_registration_takes_only_an_object() {
    let env = env().await;
    create(&env, "alice", "alice password").await;
    let (s, j, _) = accounts::login(&env, "alice", "alice password", "203.0.113.1").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let token = j["bootstrap_token"].as_str().unwrap();
    let key = new_key();
    let public_key = B64.encode(key.verifying_key().to_bytes());
    let array = json!([public_key, "Ed25519", "Firefox on Linux"]);
    let mut req = post_json("/api/auth/device-keys", array, "203.0.113.1");
    let bearer = format!("Bearer {token}").parse().unwrap();
    req.headers_mut().insert(header::AUTHORIZATION, bearer);
    let (s, j, _, _) = send(&env.app, req).await;
    assert_eq!(s, BAD, "{j}");
    let (s, j) = accounts::register_key(&env, token, &key, "203.0.113.1").await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
}

#[tokio::test]
async fn admin_setup_takes_only_an_object() {
    let env = env().await;
    let body = json!([SETUP_TOKEN, "root", "owner password 1"]);
    let req = admin::request(Method::POST, "/api/admin/setup", Some(body), None);
    let res = admin::send(&env, req).await;
    assert_eq!(res.status, BAD, "{}", res.json);
    let res = admin::setup(&env, "root", "owner password 1").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);
}

#[tokio::test]
async fn admin_login_takes_only_an_object() {
    let env = env().await;
    admin::setup(&env, "root", "owner password 1").await;
    let body = json!(["root", "owner password 1", null]);
    let req = admin::request(Method::POST, "/api/admin/login", Some(body), None);
    let res = admin::send(&env, req).await;
    assert_eq!(res.status, BAD, "{}", res.json);
    sign_in(&env, "root", "owner password 1", None).await;
}

#[tokio::test]
async fn admin_totp_confirm_takes_only_an_object() {
    let env = env().await;
    admin::setup(&env, "root", "owner password 1").await;
    let root = sign_in(&env, "root", "owner password 1", None).await;
    let post = |path: &'static str, body| admin_call(&env, Method::POST, path, body, &root);
    let res = post("/api/admin/totp/enroll", None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    let secret = data_encoding::BASE32_NOPAD
        .decode(res.json["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let code = code(&env, &secret);
    let res = post("/api/admin/totp/confirm", Some(json!([code]))).await;
    assert_eq!(res.status, BAD, "{}", res.json);
    let res = post("/api/admin/totp/confirm", Some(json!({"code": code}))).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);
}

#[tokio::test]
async fn admin_password_change_takes_only_an_object() {
    let env = env().await;
    let root = owner(&env).await;
    let path = "/api/admin/password";
    let array = json!(["owner password 1", "owner password 2"]);
    let res = admin_call(&env, Method::POST, path, Some(array), &root).await;
    assert_eq!(res.status, BAD, "{}", res.json);
    let object = json!({"currentPassword": "owner password 1", "newPassword": "owner password 2"});
    let res = admin_call(&env, Method::POST, path, Some(object), &root).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);
}

#[tokio::test]
async fn admin_mutations_take_only_an_object() {
    let env = env().await;
    let root = owner(&env).await;
    let new = json!({"username": "ops", "password": "initial password", "role": "operator"});
    let res = admin_call(&env, Method::POST, "/api/admin/admins", Some(new), &root).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);

    let cases = [
        (
            Method::POST,
            "/api/admin/admins",
            json!(["second", "initial password", "operator"]),
            json!({"username": "second", "password": "initial password", "role": "operator"}),
        ),
        (
            Method::PATCH,
            "/api/admin/admins/ops",
            json!(["owner", null]),
            json!({"role": "owner"}),
        ),
        (
            Method::POST,
            "/api/admin/accounts",
            json!(["bob", "Bob", "bob password"]),
            json!({"handle": "bob", "displayName": "Bob", "password": "bob password"}),
        ),
        (
            Method::POST,
            "/api/admin/invites",
            json!(["carol", 3600]),
            json!({"handle": "carol", "ttlSecs": 3600}),
        ),
        (
            Method::PUT,
            "/api/admin/federation/mode",
            json!(["denylist"]),
            json!({"mode": "denylist"}),
        ),
        (
            Method::POST,
            "/api/admin/federation/rules",
            json!(["deny", "domain", "evil.example", "spam"]),
            json!({"list": "deny", "scope": "domain", "value": "evil.example", "note": "spam"}),
        ),
    ];
    // Every array first, so that one failure names every route that has it.
    let mut wrong = Vec::new();
    for (method, path, array, _) in &cases {
        let res = admin_call(&env, method.clone(), path, Some(array.clone()), &root).await;
        if res.status != BAD {
            wrong.push(format!("{method} {path}: {}", res.status));
        }
    }
    assert!(wrong.is_empty(), "arrays were read: {wrong:?}");
    for (method, path, _, object) in cases {
        let res = admin_call(&env, method.clone(), path, Some(object), &root).await;
        assert!(res.status.is_success(), "{method} {path}: {}", res.json);
    }
}

#[tokio::test]
async fn push_keys_are_an_object() {
    let p = PushCast::new().await;
    let browser = Browser::new("push.example", "/keys");
    let object = browser.body();
    let mut array = object.clone();
    array["keys"] = json!([object["keys"]["p256dh"], object["keys"]["auth"]]);
    let alice = Some(&p.cast.alice);
    let (s, b) = call(&p.cast.env, alice, "POST", SUBSCRIBE, Some(array)).await;
    assert_problem(s, BAD, &b);
    let (s, b) = call(&p.cast.env, alice, "POST", SUBSCRIBE, Some(object)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

/// Bytes that are no UTF-8 are no JSON, even in a member the route ignores.
#[tokio::test]
async fn a_body_is_utf8_throughout() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    let m = id(&post(&env, &alice, &chan, text("hi")).await);
    let body = group_with_policy("public", "request", json!({}));
    let g = id(&create_group(&env, &alice, body).await);
    let reaction = chan.reaction(&m, "up");
    let message = chan.message(&m);
    let invites = format!("/api/groups/{g}/invites");
    let nickname = format!("/api/groups/{g}/members/alice@providera.com/display-name");
    let join = format!("/api/groups/{g}/join");
    let edit = r#""content":{"mime":"text/plain","text":"x"},"#;
    let cases = [
        // Read as `Object` from bytes, by `Json`, and otherwise.
        (&alice, "PUT", reaction.as_str(), ""),
        (&alice, "POST", &invites, ""),
        (&alice, "PATCH", &nickname, r#""displayNameOverride":"Al","#),
        (&alice, "PATCH", "/api/me/profile", ""),
        (&alice, "PATCH", &message, edit),
        (&bob, "POST", &join, ""),
    ];
    let mut wrong = Vec::new();
    for (by, method, path, members) in cases {
        let with = |x: &[u8]| [b"{", members.as_bytes(), b"\"x\":\"", x, b"\"}"].concat();
        let (s, p) = raw(&env, Some(by), method, path, with(b"\xff")).await;
        if s != BAD || p["errorCode"] != "bad_request" {
            wrong.push(format!("{method} {path}: {s} {p}"));
        }
        let (s, p) = raw(&env, Some(by), method, path, with("\u{ff}".as_bytes())).await;
        if !s.is_success() {
            wrong.push(format!("{method} {path}, in UTF-8: {s} {p}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// What a reaction `PUT` makes of repeated and unrepresentable members.
#[tokio::test]
async fn reaction_members_may_repeat_and_unknown_ones_need_only_be_json() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = id(&post(&env, &alice, &chan, text("hi")).await);
    for (key, body, unicode) in [
        ("a", r#"{"unicode":"x","unicode":"y"}"#, json!("y")),
        ("b", r#"{"unicode":5,"unicode":"y"}"#, json!("y")),
        ("c", r#"{"x":1e999}"#, Value::Null),
        ("d", r#"{"x":"\ud800"}"#, Value::Null),
    ] {
        let path = chan.reaction(&m, key);
        let (s, r) = raw(&env, Some(&alice), "PUT", &path, body).await;
        assert_eq!(s, StatusCode::CREATED, "{body}: {r}");
        assert_eq!(r["unicode"], unicode, "{body}");
    }
    let path = chan.reaction(&m, "e");
    for body in [
        r#"{"unicode":"y","unicode":null}"#,
        r#"{"unicode":"\ud800"}"#,
        r#"{"\ud800":1}"#,
        r#"{"x":1e}"#,
        r#"{"x":"\ud80"}"#,
    ] {
        let (s, p) = raw(&env, Some(&alice), "PUT", &path, body).await;
        assert_eq!(s, BAD, "{body}: {p}");
    }
}

/// §7.1 *Edits and deletes of a tombstone*: a body that is no object is
/// refused with authentication (step 1), before visibility (step 2), so a
/// hidden channel and a missing one answer alike.
#[tokio::test]
async fn an_edit_that_is_no_object_is_refused_before_visibility() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let hidden = json!({"type": "text", "tier": "private"});
    let hidden = group_and_channel(&env, &alice, "private", json!({}), hidden).await;
    let m = id(&post(&env, &alice, &hidden, text("hi")).await);
    let nowhere = Chan {
        g: hidden.g.clone(),
        c: "chn_nope".to_owned(),
    };
    for chan in [&hidden, &nowhere] {
        let path = chan.message(&m);
        for body in ["[]", "null", "1", r#""x""#] {
            let (s, p) = raw(&env, Some(&bob), "PATCH", &path, body).await;
            assert_problem(s, BAD, &p);
        }
        // An object, even a wrong one, meets visibility first.
        for body in ["{}", r#"{"content":5}"#] {
            let (s, p) = raw(&env, Some(&bob), "PATCH", &path, body).await;
            assert_problem(s, StatusCode::NOT_FOUND, &p);
        }
        // Authentication is first of all.
        let (s, p) = raw(&env, None, "PATCH", &path, "[]").await;
        assert_problem(s, StatusCode::UNAUTHORIZED, &p);
    }
}

/// Nor is an array an object further in.
#[tokio::test]
async fn a_nested_array_is_not_an_object() {
    use common::groups::{create_channel, create_group, env_with_remotes, group_body, id, local};

    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = id(&create_group(&env, &alice, group_body("G", "group")).await);
    let c = id(&create_channel(&env, &alice, &g, json!({"type": "text"})).await);
    let messages = format!("/api/groups/{g}/channels/{c}/messages");
    let group = format!("/api/groups/{g}");
    let content = json!({"text": "x", "mime": "text/plain"});
    for (method, path, body) in [
        ("POST", &messages, json!({"content": ["x", "text/plain"]})),
        (
            "POST",
            &messages,
            json!({"content": content, "reference": ["reply", "msg_1", "a.com"]}),
        ),
        (
            "POST",
            &messages,
            json!({"content": content, "metadata": [["https://a.com/s", "1", 1]]}),
        ),
        (
            "PATCH",
            &group,
            json!({"roles": [["editor", "Ed", "#fff"]]}),
        ),
    ] {
        let (s, p) =
            common::groups::call(&env, Some(&alice), method, path, Some(body.clone())).await;
        assert_eq!(s, axum::http::StatusCode::BAD_REQUEST, "{body}: {p}");
    }
}
