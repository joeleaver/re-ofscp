//! A `400` for a body that may carry a password, a token or anything else an
//! admin typed says nothing of what the body held.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::accounts::env;
use common::admin;
use common::groups::{Env, env_with_remotes};
use common::harness::send;
use serde_json::{Value, json};

const SECRET: &str = "hunter2hunter2";

async fn post(env: &Env, path: &str, body: String) -> (StatusCode, Value) {
    let req = Request::post(format!("https://providera.com{path}"))
        .header("host", "providera.com")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let (s, body, _, _) = send(&env.app, req).await;
    (s, body)
}

/// A number that is quoted by serde as a string is.
const NUMBER: &str = "8675309";
/// The only things a refusal says of a body.
const DETAILS: [&str; 4] = [
    "the body is not valid JSON",
    "the body does not match the schema",
    "the JSON is nested too deeply",
    "the JSON has a member with a reserved name",
];

/// Texts beyond each bound (docs/decisions/0025), holding [`SECRET`].
fn beyond_the_bounds() -> [Value; 2] {
    let deep = (0..70).fold(json!(SECRET), |inner, _| json!({ SECRET: inner }));
    let name = "$serde_json::private::RawValue";
    [deep, json!({ "password": { name: SECRET } })]
}

/// Every refused body sent to every route that reads one, with the answer.
struct Refusal {
    case: String,
    status: StatusCode,
    answer: Value,
}

async fn unauthenticated() -> Vec<Refusal> {
    let env = env_with_remotes(&[]).await;
    let mut refusals = Vec::new();
    for path in [
        "/api/auth/register",
        "/api/auth/login",
        "/api/auth/device-keys",
        "/api/admin/setup",
        "/api/admin/login",
    ] {
        for body in [
            // A bare string, and one where an object or another type is due.
            format!("\"{SECRET}\""),
            format!("[\"{SECRET}\"]"),
            format!("{{\"handle\": {{\"{SECRET}\": 1}}}}"),
            format!("{{\"password\": [\"{SECRET}\"]}}"),
            format!("{{\"{SECRET}\": 1}}"),
            format!("{{\"password\": \"{SECRET}\""),
            SECRET.to_owned(),
            beyond_the_bounds()[0].to_string(),
            beyond_the_bounds()[1].to_string(),
            format!(
                "{{\"password\": {NUMBER}, \"handle\": {NUMBER}, \"username\": {NUMBER}, \
                  \"setupToken\": {NUMBER}, \"publicKey\": {NUMBER}, \"keyId\": {NUMBER}}}"
            ),
        ] {
            let (status, answer) = post(&env, path, body.clone()).await;
            refusals.push(Refusal {
                case: format!("{path} {body}"),
                status,
                answer,
            });
        }
    }
    refusals
}

/// The same for the admin routes that read a body from a signed-in admin.
async fn signed_in() -> Vec<Refusal> {
    let env = env().await;
    let owner = admin::owner(&env).await;
    let number: Value = NUMBER.parse().unwrap();
    let mut refusals = Vec::new();
    for (method, path) in [
        (Method::POST, "/api/admin/totp/confirm"),
        (Method::POST, "/api/admin/password"),
        (Method::POST, "/api/admin/admins"),
        (Method::PATCH, "/api/admin/admins/root"),
        (Method::POST, "/api/admin/accounts"),
        (Method::POST, "/api/admin/invites"),
        (Method::PUT, "/api/admin/federation/mode"),
        (Method::POST, "/api/admin/federation/rules"),
    ] {
        for body in [
            beyond_the_bounds()[0].clone(),
            beyond_the_bounds()[1].clone(),
            json!(SECRET),
            json!([SECRET]),
            json!({ SECRET: 1 }),
            // Every member of every one of these bodies, of a type that
            // serde quotes when another is due. Serde stops at the first it
            // cannot read, in the body's order.
            json!({
                "code": number, "currentPassword": number, "newPassword": number,
                "username": number, "password": number, "role": SECRET,
                "handle": number, "displayName": number, "ttlSecs": SECRET,
                "disabled": SECRET, "mode": SECRET, "list": SECRET,
                "scope": SECRET, "value": number, "note": number,
            }),
            // One at a time: a wrong type is reported, not an unknown name.
            json!({ "disabled": SECRET }),
            json!({ "role": SECRET }),
            json!({ "handle": number }),
            json!({ "ttlSecs": SECRET }),
            json!({ "mode": SECRET }),
            json!({ "list": SECRET }),
            json!({ "scope": SECRET }),
            json!({ "value": number }),
            json!({ "note": number }),
        ] {
            let res = admin::call(&env, method.clone(), path, Some(body.clone()), &owner).await;
            refusals.push(Refusal {
                case: format!("{method} {path} {body}"),
                status: res.status,
                answer: res.json,
            });
        }
    }
    refusals
}

/// The answer says nothing of what the body held, whatever it says.
fn assert_no_echo(refusals: &[Refusal]) {
    for r in refusals {
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "{}: {}",
            r.case,
            r.answer
        );
        let answer = r.answer.to_string();
        for value in [SECRET, NUMBER] {
            assert!(!answer.contains(value), "{}: {answer}", r.case);
        }
    }
}

/// The answer says one of the fixed things.
fn assert_fixed_text(refusals: &[Refusal]) {
    for r in refusals {
        let detail = r.answer["detail"].as_str().unwrap_or_default();
        assert!(DETAILS.contains(&detail), "{}: {}", r.case, r.answer);
    }
}

#[tokio::test]
async fn a_refused_body_is_never_echoed() {
    assert_no_echo(&unauthenticated().await);
}

#[tokio::test]
async fn a_refused_body_is_answered_a_fixed_text() {
    assert_fixed_text(&unauthenticated().await);
}

#[tokio::test]
async fn a_signed_in_admins_refused_body_is_never_echoed() {
    assert_no_echo(&signed_in().await);
}

#[tokio::test]
async fn a_signed_in_admins_refused_body_is_answered_a_fixed_text() {
    assert_fixed_text(&signed_in().await);
}
