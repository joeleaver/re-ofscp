//! Guest accounts provisioned from invites (tests/guests.rs; §4.8,
//! docs/decisions/0031).

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use super::groups::{Env, Party, call};
use super::harness::{new_key, send, signed};

/// The body of `POST /api/invites/{token}/guest` for `key`.
pub fn guest_body(key: &SigningKey, display_name: &str) -> Value {
    json!({
        "displayName": display_name,
        "public_key": B64.encode(key.verifying_key().to_bytes()),
        "algorithm": "Ed25519",
        "device_name": "guest laptop",
    })
}

/// `POST /api/invites/{token}/guest` with `body`, unsigned.
pub async fn provision_http(env: &Env, token: &str, body: Value) -> (StatusCode, Value) {
    let path = format!("/api/invites/{token}/guest");
    call(env, None, "POST", &path, Some(body)).await
}

/// Provision a guest from `token`; panics unless `201`. Returns the guest,
/// able to sign, and the response.
pub async fn provision(env: &Env, token: &str) -> (Party, Value) {
    let key = new_key();
    let (s, r) = provision_http(env, token, guest_body(&key, "Guest Ada")).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let guest = Party {
        actor: r["actor"].as_str().unwrap().to_owned(),
        key,
        key_id: r["key_id"].as_str().unwrap().to_owned(),
    };
    (guest, r)
}

/// A request signed by `by` at `timestamp` rather than the usual `NOW`.
pub async fn call_at(
    env: &Env,
    by: &Party,
    method: &str,
    path: &str,
    body: Option<Value>,
    timestamp: &str,
) -> (StatusCode, Value) {
    let text = body.map(|b| b.to_string()).unwrap_or_default();
    let req = signed(
        &by.key, &by.actor, &by.key_id, method, path, &text, timestamp,
    );
    let (s, j, _, _) = send(&env.app, req).await;
    (s, j)
}
