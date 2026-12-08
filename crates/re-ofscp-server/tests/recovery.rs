//! Password recovery by mail (spec §4.1.3, lost-conn/ofscp#71;
//! docs/decisions/0033), against a real rhypedb-server and a fake mail
//! transport.

mod common;

use axum::http::StatusCode;
use common::accounts::*;
use common::harness::*;
use common::recovery::*;
use serde_json::json;

const NEW_PASSWORD: &str = "a brand new passphrase";

/// Request → mail → confirm → sign in with the new password; the old
/// password, every device key and the unused bootstrap token stop working.
#[tokio::test]
async fn a_mailed_token_resets_the_password_and_signs_every_device_out() {
    let (env, mail) = mail_env().await;
    let boot = register(&env, "alice", Some("alice@mail.example"), "10.1.0.1").await;
    let (s, _) = register_key(&env, &boot, &new_key(), "10.1.0.1").await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, login_boot, _) = login(&env, "alice", "correct horse battery", "10.1.0.2").await;
    let unused_boot = login_boot["bootstrap_token"].as_str().unwrap().to_owned();
    let store = &env.state.accounts.store;
    let user = store.find_user("alice").await.unwrap().unwrap();
    assert_eq!(store.active_keys(&user).await.unwrap().len(), 1);

    common::assert_valid(&recover_schema(), &json!({"handle": "alice"}));
    let (s, j, text, _) = recover(&env, "alice", "10.1.0.3").await;
    assert_eq!(s, StatusCode::ACCEPTED, "{text}");
    assert_eq!(j, json!({}));
    settle(&env).await;
    let sent = mail.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "alice@mail.example");
    assert_eq!(sent[0].subject, "Reset your password on providera.com");
    let token = sent[0].token();
    assert!(token.len() >= 43, "{token}");

    // A password the registration rules refuse is refused first, and the
    // token is kept.
    let (s, j, _) = confirm(&env, &token, "short", "10.1.0.4").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "bad_request");

    let (s, _, text) = confirm(&env, &token, NEW_PASSWORD, "10.1.0.4").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{text}");
    assert!(text.is_empty());

    let (s, _, _) = login(&env, "alice", "correct horse battery", "10.1.0.5").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, j, _) = login(&env, "alice", NEW_PASSWORD, "10.1.0.6").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let user = store.find_user("alice").await.unwrap().unwrap();
    assert!(store.active_keys(&user).await.unwrap().is_empty());
    // The reset marked the old key's row revoked itself: nothing is left
    // for a login to tidy.
    let now = env.state.verifier.now();
    assert!(
        store
            .revoke_stale_keys("alice", now)
            .await
            .unwrap()
            .is_empty()
    );
    let (s, _) = register_key(&env, &unused_boot, &new_key(), "10.1.0.7").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Spent.
    let (s, j, _) = confirm(&env, &token, "yet another passphrase", "10.1.0.8").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");
}

/// Unknown, disabled and address-less accounts, and a dead transport, are
/// answered exactly as a real one; only a malformed handle differs.
#[tokio::test]
async fn every_valid_handle_gets_the_same_answer() {
    let (env, mail) = mail_env().await;
    register(&env, "real", Some("real@mail.example"), "10.2.0.1").await;
    register(&env, "nomail", None, "10.2.0.2").await;
    register(&env, "gone", Some("gone@mail.example"), "10.2.0.3").await;
    let gone = env
        .state
        .accounts
        .store
        .find_user("gone")
        .await
        .unwrap()
        .unwrap();
    env.state
        .accounts
        .disable_account(&gone, SIGNED_AT.unix_timestamp())
        .await
        .unwrap();

    let mut answers = Vec::new();
    for (i, handle) in ["real", "nobody", "nomail", "gone"].iter().enumerate() {
        let (s, _, text, retry) = recover(&env, handle, &format!("10.2.1.{i}")).await;
        answers.push((s, text, retry));
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    assert_eq!(answers[0].0, StatusCode::ACCEPTED);
    settle(&env).await;
    let sent = mail.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].to, "real@mail.example");

    mail.fail();
    let (s, _, text, _) = recover(&env, "real", "10.2.2.1").await;
    assert_eq!((s, text), (answers[0].0, answers[0].1.clone()));
    settle(&env).await;

    let (s, j, _, _) = recover(&env, "Not A Handle!", "10.2.3.1").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "bad_request");
}

/// A newer token supersedes the older one; a token expires after 30
/// minutes; disabling the account spends it.
#[tokio::test]
async fn tokens_are_superseded_expire_and_die_with_the_account() {
    let (env, mail) = mail_env().await;
    register(&env, "bob", Some("bob@mail.example"), "10.3.0.1").await;
    recover(&env, "bob", "10.3.1.1").await;
    settle(&env).await;
    recover(&env, "bob", "10.3.1.2").await;
    settle(&env).await;
    let sent = mail.sent();
    let (first, second) = (sent[0].token(), sent[1].token());
    assert_ne!(first, second);
    let (s, j, _) = confirm(&env, &first, NEW_PASSWORD, "10.3.2.1").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");

    common::admin::advance(&env, 30 * 60 + 1);
    let (s, j, _) = confirm(&env, &second, NEW_PASSWORD, "10.3.2.2").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");

    recover(&env, "bob", "10.3.1.3").await;
    settle(&env).await;
    let third = mail.sent()[2].token();
    let bob = env
        .state
        .accounts
        .store
        .find_user("bob")
        .await
        .unwrap()
        .unwrap();
    let now = env.state.verifier.now();
    env.state.accounts.disable_account(&bob, now).await.unwrap();
    let (s, j, _) = confirm(&env, &third, NEW_PASSWORD, "10.3.2.3").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");

    // An empty token fails the body's schema: `bad_request` (step 1).
    let (s, j, _) = confirm(&env, "", NEW_PASSWORD, "10.3.3.0").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "bad_request");
    for junk in ["rt_", "rt_not-a-token", "nonsense", &"x".repeat(5_000)] {
        let (s, j, _) = confirm(&env, junk, NEW_PASSWORD, "10.3.3.1").await;
        assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");
    }
}

/// Without a transport: `503` for every valid handle, with no
/// `Retry-After`, and discovery leaves the endpoint out. The checks keep
/// §4.1.3's order: `400` for a bad handle, then `429`, then `503`. With a
/// transport, discovery advertises the endpoint.
#[tokio::test]
async fn recovery_is_only_offered_when_mail_can_be_sent() {
    let off = env().await;
    for handle in ["Not A Handle!", "alice@providera.com"] {
        let (s, j, _, _) = recover(&off, handle, "10.4.1.1").await;
        assert_problem(s, &j, StatusCode::BAD_REQUEST, "bad_request");
    }
    // Five recovery requests per client at once, then 429 ahead of 503.
    for _ in 0..5 {
        let (s, _, _, _) = recover(&off, "alice", "10.4.2.1").await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    }
    let (s, j, _, retry) = recover(&off, "alice", "10.4.2.1").await;
    assert_problem(s, &j, StatusCode::TOO_MANY_REQUESTS, "too_many_requests");
    assert!(retry.is_some());
    for (i, handle) in ["alice", "nobody"].iter().enumerate() {
        let (s, j, _, retry) = recover(&off, handle, &format!("10.4.0.{i}")).await;
        assert_problem(
            s,
            &j,
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
        );
        assert!(
            j["detail"].as_str().unwrap().contains("no mail transport"),
            "{j}"
        );
        // Waiting will not help: no `Retry-After` (§4.1.3).
        assert_eq!(retry, None);
    }
    let discovery = common::schema("provider-discovery.json");
    let (s, doc, _, _) = send(&off.app, get("/.well-known/ofscp-provider")).await;
    assert_eq!(s, StatusCode::OK);
    common::assert_valid(&discovery, &doc);
    assert!(
        doc["provider"]["authentication"]
            .get("recovery_endpoint")
            .is_none(),
        "{doc}"
    );

    let (on, _) = mail_env().await;
    let (_, doc, _, _) = send(&on.app, get("/.well-known/ofscp-provider")).await;
    common::assert_valid(&discovery, &doc);
    assert_eq!(
        doc["provider"]["authentication"]["recovery_endpoint"],
        "https://providera.com/api/auth/recover"
    );
}

/// The confirm endpoint takes unknown fields and refuses a missing one.
#[tokio::test]
async fn confirm_bodies_follow_the_schema() {
    let (env, _) = mail_env().await;
    let body = json!({"token": "rt_x", "newPassword": NEW_PASSWORD, "extra": 1});
    let (s, j, _, _) = send(
        &env.app,
        post_json("/api/auth/recover/confirm", body, "10.5.0.1"),
    )
    .await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");
    let body = json!({"token": "rt_x"});
    let (s, _, _, _) = send(
        &env.app,
        post_json("/api/auth/recover/confirm", body, "10.5.0.2"),
    )
    .await;
    assert!(s.is_client_error(), "{s}");
}
