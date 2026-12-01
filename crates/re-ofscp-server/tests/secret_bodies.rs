//! A `400` for a body that carries a password or token says nothing of what
//! the body held.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use common::accounts::env;
use common::admin;
use common::groups::{Env, env_with_remotes};
use common::harness::send;

const SECRET: &str = "hunter2hunter2";

async fn post(env: &Env, path: &str, body: String) -> (StatusCode, String) {
    let req = Request::post(format!("https://providera.com{path}"))
        .header("host", "providera.com")
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let (s, body, _, _) = send(&env.app, req).await;
    (s, body.to_string())
}

#[tokio::test]
async fn a_refused_body_is_never_echoed() {
    let env = env_with_remotes(&[]).await;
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
            // A number is quoted by serde too.
            "{\"password\": 8675309, \"handle\": 8675309, \"username\": 8675309, \
              \"setupToken\": 8675309, \"publicKey\": 8675309, \"keyId\": 8675309}"
                .to_owned(),
        ] {
            let (s, answer) = post(&env, path, body.clone()).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{path} {body}: {answer}");
            for value in [SECRET, "8675309"] {
                assert!(!answer.contains(value), "{path} {body}: {answer}");
            }
            assert!(answer.contains("the body "), "{path} {body}: {answer}");
        }
    }
}

/// The same for the admin routes that take a password or code from a
/// signed-in admin.
#[tokio::test]
async fn a_signed_in_admins_refused_body_is_never_echoed() {
    use serde_json::json;
    let env = env().await;
    let owner = admin::owner(&env).await;
    for path in [
        "/api/admin/totp/confirm",
        "/api/admin/password",
        "/api/admin/admins",
        "/api/admin/accounts",
    ] {
        for body in [
            json!(SECRET),
            json!([SECRET]),
            json!({ SECRET: 1 }),
            // Every member of every one of these bodies, of a type that
            // serde quotes when a string is due, and the reverse.
            json!({
                "code": 8675309, "currentPassword": 8675309, "newPassword": 8675309,
                "username": 8675309, "password": 8675309, "role": SECRET,
                "handle": 8675309, "displayName": 8675309,
            }),
        ] {
            let res = admin::call(&env, Method::POST, path, Some(body.clone()), &owner).await;
            let answer = res.json.to_string();
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{path} {body}: {answer}"
            );
            for value in [SECRET, "8675309"] {
                assert!(!answer.contains(value), "{path} {body}: {answer}");
            }
            assert!(answer.contains("the body "), "{path} {body}: {answer}");
        }
    }
}
