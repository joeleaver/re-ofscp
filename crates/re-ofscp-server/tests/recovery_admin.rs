//! Admin-issued password resets (docs/decisions/0033): the fallback when a
//! provider cannot mail, audited, operator or above.

mod common;

use axum::http::{Method, StatusCode};
use common::accounts::*;
use common::admin::*;
use common::harness::SIGNED_AT;
use common::recovery::{assert_problem, confirm};

fn path(handle: &str) -> String {
    format!("/api/admin/accounts/{handle}/password-reset")
}

/// An operator issues a token on a provider with no mail transport; the
/// user spends it at the standard confirm endpoint. The audit log names the
/// admin and never holds the token.
#[tokio::test]
async fn an_operator_issues_a_reset_token_and_it_is_audited() {
    let env = env().await;
    assert!(!env.state.recovery.enabled());
    create(&env, "alice", "correct horse battery").await;
    let root = owner(&env).await;
    let ops = admin_with_role(&env, &root, "ops", "operator").await;
    let viewer = admin_with_role(&env, &root, "viewer", "read_only").await;

    let res = call(&env, Method::POST, &path("alice"), None, &viewer).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.json);

    let res = call(&env, Method::POST, &path("alice"), None, &ops).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);
    assert_eq!(
        res.headers["cache-control"], "no-store",
        "the body is a secret"
    );
    assert_eq!(res.json["handle"], "alice");
    let token = res.json["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("rt_"), "{token}");
    assert!(res.json["expiresAt"].as_str().is_some());

    // A second issue supersedes the first.
    let res = call(&env, Method::POST, &path("alice"), None, &ops).await;
    let newer = res.json["token"].as_str().unwrap().to_owned();
    let (s, j, _) = confirm(&env, &token, "a brand new passphrase", "10.10.0.1").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");
    let (s, _, text) = confirm(&env, &newer, "a brand new passphrase", "10.10.0.1").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{text}");
    let (s, j, _) =
        common::accounts::login(&env, "alice", "a brand new passphrase", "10.10.0.2").await;
    assert_eq!(s, StatusCode::OK, "{j}");

    let entries = audit(&env, &root).await;
    let text = serde_json::to_string(&entries).unwrap();
    assert!(!text.contains(&token) && !text.contains(&newer), "{text}");
    let issued: Vec<_> = entries
        .iter()
        .filter(|e| e["action"] == "account.password_reset")
        .collect();
    assert!(
        issued
            .iter()
            .any(|e| e["admin"] == "ops" && e["target"] == "alice" && e["outcome"] == "ok")
    );
    assert!(
        issued
            .iter()
            .any(|e| e["admin"] == "viewer" && e["outcome"] == "denied")
    );
}

/// Unknown accounts are `404`; disabled ones `409`. Both are audited as
/// failed.
#[tokio::test]
async fn resets_need_an_active_account() {
    let env = env().await;
    create(&env, "gone", "correct horse battery").await;
    let user = env
        .state
        .accounts
        .store
        .find_user("gone")
        .await
        .unwrap()
        .unwrap();
    env.state
        .accounts
        .disable_account(&user, SIGNED_AT.unix_timestamp())
        .await
        .unwrap();
    let root = owner(&env).await;
    let res = call(&env, Method::POST, &path("nobody"), None, &root).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.json);
    let res = call(&env, Method::POST, &path("gone"), None, &root).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.json);
    let entries = audit(&env, &root).await;
    let failed = entries
        .iter()
        .filter(|e| e["action"] == "account.password_reset" && e["outcome"] == "failed")
        .count();
    assert_eq!(failed, 2);
}
