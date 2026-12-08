//! Password recovery requests (tests/recovery*.rs; §4.1.3,
//! lost-conn/ofscp#71).

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::accounts::{Env, EnvOptions, env_with, post_json};
use super::harness::send;
use super::mail::FakeSender;

/// The request schemas of lost-conn/ofscp#71 (head 3703320), not yet on
/// the spec's `main`; their `$ref`s resolve against the spec checkout.
pub fn recover_schema() -> jsonschema::Validator {
    super::schema_value(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.invalid/ofscp/schemas/v0.1/auth-recover-request.json",
        "type": "object",
        "properties": {"handle": {"$ref": "./defs/common.json#/$defs/Handle"}},
        "required": ["handle"],
        "additionalProperties": true
    }))
}

/// See [`recover_schema`].
pub fn confirm_schema() -> jsonschema::Validator {
    super::schema_value(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://example.invalid/ofscp/schemas/v0.1/auth-recover-confirm-request.json",
        "type": "object",
        "properties": {
            "token": {"type": "string", "minLength": 1},
            "newPassword": {"type": "string", "minLength": 8}
        },
        "required": ["token", "newPassword"],
        "additionalProperties": true
    }))
}

/// A provider with open registration whose recovery mail goes to the
/// returned fake.
pub async fn mail_env() -> (Env, Arc<FakeSender>) {
    let mail = FakeSender::new();
    let env = env_with(EnvOptions {
        registration: Some("open"),
        mail: Some(mail.clone()),
        ..EnvOptions::default()
    })
    .await;
    (env, mail)
}

/// Register `handle` (password "correct horse battery") with
/// `recovery_email`, from `ip`. Returns its bootstrap token.
pub async fn register(env: &Env, handle: &str, recovery_email: Option<&str>, ip: &str) -> String {
    let mut body = json!({"handle": handle, "password": "correct horse battery"});
    if let Some(e) = recovery_email {
        body["recoveryEmail"] = json!(e);
    }
    let (s, j, _, _) = send(&env.app, post_json("/api/auth/register", body, ip)).await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    j["bootstrap_token"].as_str().unwrap().to_owned()
}

/// `POST /api/auth/recover` for `handle` from `ip`: status, JSON body,
/// raw body, `Retry-After`.
pub async fn recover(
    env: &Env,
    handle: &str,
    ip: &str,
) -> (StatusCode, Value, String, Option<String>) {
    let body = json!({"handle": handle});
    send(&env.app, post_json("/api/auth/recover", body, ip)).await
}

/// `POST /api/auth/recover/confirm` from `ip` (body schema-checked): status,
/// JSON body, raw body.
pub async fn confirm(
    env: &Env,
    token: &str,
    password: &str,
    ip: &str,
) -> (StatusCode, Value, String) {
    let body = json!({"token": token, "newPassword": password});
    if password.chars().count() >= 8 && !token.is_empty() {
        super::assert_valid(&confirm_schema(), &body);
    }
    let (s, j, t, _) = send(&env.app, post_json("/api/auth/recover/confirm", body, ip)).await;
    (s, j, t)
}

/// Wait for every recovery request taken so far to finish its work.
pub async fn settle(env: &Env) {
    env.state.recovery.idle().await;
}

/// Assert `j` is a schema-valid problem with `status` and `code`.
pub fn assert_problem(s: StatusCode, j: &Value, status: StatusCode, code: &str) {
    assert_eq!(s, status, "{j}");
    super::assert_valid(&super::schema("problem-details.json"), j);
    assert_eq!(j["errorCode"], code, "{j}");
    assert_eq!(j["type"], format!("https://providera.com/problems/{code}"));
}
