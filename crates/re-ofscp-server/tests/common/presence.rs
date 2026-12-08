//! Real-time presence over the WebSocket (tests/ws_presence*.rs): connected
//! parties, presence commands, and every event checked against its spec
//! schema.

use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::accounts::Env;
use super::groups::{Party, call};
use super::harness::SIGNED_AT;
use super::ws::{Client, serve};
use super::{assert_valid, schema};

/// How long a test waits to be sure nothing more arrives.
pub const QUIET: Duration = Duration::from_millis(400);

/// The uniform presence of a viewer not permitted to see a subject, and of
/// a never-connected subject who never set a presence (§6.1, §7.5).
pub fn hidden() -> Value {
    json!({"availability": "offline", "metadata": []})
}

/// `env`'s router, served on a loopback port.
pub async fn serve_env(env: &Env) -> SocketAddr {
    serve(env.app.clone()).await
}

/// `who`, connected to `addr` and authenticated.
pub async fn connect(addr: SocketAddr, who: &Party) -> Client {
    let mut c = Client::connect(addr, "10.0.0.2").await;
    c.authenticate(
        &who.actor,
        &who.key_id,
        &who.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    c
}

/// The next event, checked against its `ws/` schema.
pub async fn event(c: &mut Client) -> Value {
    let e = c.event().await;
    let file = e["type"].as_str().unwrap().replace('.', "-");
    assert_valid(&schema(&format!("ws/{file}.json")), &e);
    e
}

/// The next `presence.update`: (user, presence).
pub async fn update(c: &mut Client) -> (String, Value) {
    let e = event(c).await;
    assert_eq!(e["type"], "presence.update", "{e}");
    assert!(e.get("correlationId").is_none(), "{e}");
    (
        e["data"]["user"].as_str().unwrap().to_owned(),
        e["data"]["presence"].clone(),
    )
}

/// The next `presence.update`, which must be `user`'s: its presence.
pub async fn update_of(c: &mut Client, user: &str) -> Value {
    let (who, presence) = update(c).await;
    assert_eq!(who, user, "{presence}");
    presence
}

/// Send `presence.subscribe` for `users`; returns the command id.
pub async fn subscribe_cmd(c: &mut Client, users: &[&str]) -> String {
    c.command("presence.subscribe", json!({ "users": users }))
        .await
}

/// Subscribe to `users`, expecting all of them accepted: the ack, then one
/// snapshot each (in any order). Returns the snapshots by user, in the
/// order of `users`.
pub async fn subscribe(c: &mut Client, users: &[&str]) -> Vec<Value> {
    let cmd = subscribe_cmd(c, users).await;
    let ack = event(c).await;
    assert_eq!(ack["type"], "presence.subscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);
    assert_eq!(ack["data"]["users"], json!(users));
    snapshots(c, users).await
}

/// One snapshot for each of `users`, in any order: the presences in the
/// order of `users`.
pub async fn snapshots(c: &mut Client, users: &[&str]) -> Vec<Value> {
    let mut got = std::collections::HashMap::new();
    for _ in users {
        let (who, presence) = update(c).await;
        assert!(got.insert(who.clone(), presence).is_none(), "{who} twice");
    }
    users
        .iter()
        .map(|u| {
            got.remove(*u)
                .unwrap_or_else(|| panic!("no snapshot of {u}"))
        })
        .collect()
}

/// The next event, which must be an `error` answering `cmd`.
pub async fn error(c: &mut Client, cmd: &str) -> Value {
    let e = event(c).await;
    assert_eq!(e["type"], "error", "{e}");
    assert_eq!(e["correlationId"], cmd, "{e}");
    e["data"].clone()
}

/// `PUT /api/me/presence` as `who`: the response.
pub async fn put_presence(env: &Env, who: &Party, body: Value) -> Value {
    let (s, p) = call(env, Some(who), "PUT", "/api/me/presence", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    p
}

/// `PUT /api/me/privacy` as `who`.
pub async fn put_privacy(env: &Env, who: &Party, body: Value) {
    let (s, p) = call(env, Some(who), "PUT", "/api/me/privacy", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

/// `GET /api/users/{subject}/presence` as `viewer`.
pub async fn rest_presence(env: &Env, viewer: &Party, subject: &str) -> Value {
    let path = format!("/api/users/{subject}/presence");
    let (s, p) = call(env, Some(viewer), "GET", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_valid(&schema("presence.json"), &p);
    p
}
