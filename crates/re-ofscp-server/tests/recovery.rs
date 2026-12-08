//! Account recovery by mail, end to end (§4.1.3, lost-conn/ofscp#71;
//! docs/decisions/0033): the token's life (use, reuse, expiry,
//! superseding) and what a reset ends.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::http::StatusCode;
use common::accounts::{get, login, register_key};
use common::harness::{new_key, send};
use common::recovery::{FakeMail, account, confirm, env_with_mail, recover, token_of};
use common::{assert_valid, schema};
use re_ofscp_types::auth::MAX_PASSWORD_LEN;
use serde_json::json;

const OLD: &str = "old password 1";
const NEW: &str = "new password 2";

#[tokio::test]
async fn a_mailed_token_resets_the_password_and_ends_every_old_credential() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;

    // A device registered before, and a bootstrap token minted on the old
    // password but not yet used.
    let (s, j, _) = login(&env, "alice", OLD, "198.51.100.1").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (s, j) = register_key(
        &env,
        j["bootstrap_token"].as_str().unwrap(),
        &new_key(),
        "198.51.100.1",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    let (_, j, _) = login(&env, "alice", OLD, "198.51.100.1").await;
    let stale_bootstrap = j["bootstrap_token"].as_str().unwrap().to_owned();

    let request = json!({ "handle": "alice" });
    assert_valid(&schema("auth-recover-request.json"), &request);
    let (s, j, retry) = recover(&env, "alice", "198.51.100.2").await;
    assert_eq!((s, &j, retry), (StatusCode::ACCEPTED, &json!({}), None));

    let sent = mail.wait_for(1).await;
    assert_eq!(sent[0].to, "alice@mail.example");
    assert_eq!(sent[0].subject, "Reset your password on providera.com");
    let token = token_of(&sent[0]);
    assert!(token.starts_with("rt_") && token.len() >= 40, "{token}");
    assert!(
        sent[0]
            .body
            .contains(&format!("https://providera.com/recover?token={token}\n"))
    );

    // A password breaking the rules is `400 bad_request` and spends
    // nothing (#71 steps 1 and 2): too short, counted in characters as
    // well as bytes, or longer than this provider's rules allow.
    let too_long = "p".repeat(MAX_PASSWORD_LEN + 1);
    for weak in ["short", "ééééééé", too_long.as_str()] {
        let (s, j, _) = confirm(&env, &token, weak, "198.51.100.3").await;
        assert_eq!(
            (s, j["errorCode"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_request")),
            "{j}"
        );
        assert_valid(&schema("problem-details.json"), &j);
    }

    let body = json!({ "token": token, "newPassword": NEW });
    assert_valid(&schema("auth-recover-confirm-request.json"), &body);
    let (s, _, text) = confirm(&env, &token, NEW, "198.51.100.3").await;
    assert_eq!((s, text.as_str()), (StatusCode::NO_CONTENT, ""));

    // Every key is revoked, the stale bootstrap token registers nothing,
    // and only the new password signs in.
    let (s, j, _, _) = send(&env.app, get("/.well-known/ofscp/users/alice/keys")).await;
    assert_eq!((s, &j["keys"]), (StatusCode::OK, &json!([])), "{j}");
    let (s, _) = register_key(&env, &stale_bootstrap, &new_key(), "198.51.100.1").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = login(&env, "alice", OLD, "198.51.100.4").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, j, _) = login(&env, "alice", NEW, "198.51.100.4").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (s, j) = register_key(
        &env,
        j["bootstrap_token"].as_str().unwrap(),
        &new_key(),
        "198.51.100.4",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{j}");

    // The token works once.
    let (s, j, _) = confirm(&env, &token, "another password 3", "198.51.100.5").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{j}");
    assert_eq!(j["errorCode"], "recovery_token_invalid");
    assert_eq!(
        j["type"],
        "https://providera.com/problems/recovery_token_invalid"
    );
    assert_valid(&schema("problem-details.json"), &j);
}

#[tokio::test]
async fn a_token_expires_and_unknown_tokens_get_the_same_code() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;
    recover(&env, "alice", "198.51.100.1").await;
    let token = token_of(&mail.wait_for(1).await[0]);

    common::admin::advance(&env, 15 * 60);
    let expired = confirm(&env, &token, NEW, "198.51.100.2").await;
    let unknown = confirm(
        &env,
        "rt_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        NEW,
        "198.51.100.2",
    )
    .await;
    let foreign = confirm(&env, "not-one-of-ours", NEW, "198.51.100.2").await;
    for (s, j, _) in [&expired, &unknown, &foreign] {
        assert_eq!(
            (*s, j["errorCode"].as_str()),
            (StatusCode::BAD_REQUEST, Some("recovery_token_invalid")),
            "{j}"
        );
    }
    // One code, one text: nothing says which case it was.
    assert_eq!(expired.1["detail"], unknown.1["detail"]);
    let (s, _, _) = login(&env, "alice", OLD, "198.51.100.3").await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_new_token_supersedes_the_last_one() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;
    recover(&env, "alice", "198.51.100.1").await;
    recover(&env, "alice", "198.51.100.2").await;
    let sent = mail.wait_for(2).await;
    let (first, second) = (token_of(&sent[0]), token_of(&sent[1]));
    assert_ne!(first, second);

    let (s, j, _) = confirm(&env, &first, NEW, "198.51.100.3").await;
    assert_eq!(
        (s, j["errorCode"].as_str()),
        (StatusCode::BAD_REQUEST, Some("recovery_token_invalid"))
    );
    let (s, _, _) = confirm(&env, &second, NEW, "198.51.100.3").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_disabled_account_cannot_redeem_its_token() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;
    recover(&env, "alice", "198.51.100.1").await;
    let token = token_of(&mail.wait_for(1).await[0]);

    let user = env
        .state
        .accounts
        .store
        .find_user("alice")
        .await
        .unwrap()
        .unwrap();
    env.state
        .accounts
        .disable_account(&user, env.state.verifier.now())
        .await
        .unwrap();
    let (s, j, _) = confirm(&env, &token, NEW, "198.51.100.2").await;
    assert_eq!(
        (s, j["errorCode"].as_str()),
        (StatusCode::BAD_REQUEST, Some("recovery_token_invalid"))
    );
}

#[tokio::test]
async fn a_failed_send_leaves_no_usable_token() {
    let mail = Arc::new(FakeMail::default());
    // One worker: bob's mail is sent only once alice's failed send has been
    // wholly dealt with.
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;
    account(&env, "bob", OLD, Some("bob@mail.example")).await;
    mail.failing.store(true, Ordering::SeqCst);
    let (s, j, _) = recover(&env, "alice", "198.51.100.1").await;
    // The transport's failure for one address is still `202` (#71).
    assert_eq!((s, j), (StatusCode::ACCEPTED, json!({})));
    let unsent = token_of(&mail.wait_for_attempts(1).await[0]);
    mail.failing.store(false, Ordering::SeqCst);
    recover(&env, "bob", "198.51.100.2").await;
    assert_eq!(mail.wait_for(1).await[0].to, "bob@mail.example");

    // No later token of alice's has superseded it: the failure itself
    // ended the unsent token.
    let (s, j, _) = confirm(&env, &unsent, NEW, "198.51.100.3").await;
    assert_eq!(
        (s, j["errorCode"].as_str()),
        (StatusCode::BAD_REQUEST, Some("recovery_token_invalid"))
    );
    let (s, _, _) = login(&env, "alice", OLD, "198.51.100.4").await;
    assert_eq!(s, StatusCode::OK);

    // Asking again works.
    recover(&env, "alice", "198.51.100.5").await;
    let sent = mail.wait_for(2).await;
    let (s, _, _) = confirm(&env, &token_of(&sent[1]), NEW, "198.51.100.3").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn of_two_concurrent_confirms_with_one_token_exactly_one_succeeds() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;
    recover(&env, "alice", "198.51.100.1").await;
    let token = token_of(&mail.wait_for(1).await[0]);

    let (a, b) = tokio::join!(
        confirm(&env, &token, "first password 1", "198.51.100.2"),
        confirm(&env, &token, "second password 2", "198.51.100.3"),
    );
    let won: Vec<_> = [(&a, "first password 1"), (&b, "second password 2")]
        .into_iter()
        .filter(|((s, _, _), _)| *s == StatusCode::NO_CONTENT)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(won.len(), 1, "{a:?} {b:?}");
    let lost = if a.0 == StatusCode::NO_CONTENT {
        &b
    } else {
        &a
    };
    assert_eq!(
        (lost.0, lost.1["errorCode"].as_str()),
        (StatusCode::BAD_REQUEST, Some("recovery_token_invalid"))
    );
    let (s, _, _) = login(&env, "alice", won[0], "198.51.100.4").await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_bootstrap_token_minted_on_the_old_password_after_the_reset_is_refused() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", OLD, Some("alice@mail.example")).await;
    // A login reads the account and verifies the old password...
    let read = env
        .state
        .accounts
        .store
        .find_user("alice")
        .await
        .unwrap()
        .unwrap();
    let (s, _, _) = login(&env, "alice", OLD, "198.51.100.1").await;
    assert_eq!(s, StatusCode::OK);

    // ...the reset runs...
    recover(&env, "alice", "198.51.100.2").await;
    let token = token_of(&mail.wait_for(1).await[0]);
    let (s, _, _) = confirm(&env, &token, NEW, "198.51.100.3").await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // ...and only then does that login mint its bootstrap token, on the
    // hash it read. The reset could not revoke a token that did not exist
    // yet: the binding to the old password is what refuses it.
    let late = env
        .state
        .accounts
        .tokens
        .issue("alice", &read.password_hash, env.state.verifier.now())
        .unwrap();
    let (s, _) = register_key(&env, &late, &new_key(), "198.51.100.1").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, j, _) = login(&env, "alice", NEW, "198.51.100.4").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (s, j) = register_key(
        &env,
        j["bootstrap_token"].as_str().unwrap(),
        &new_key(),
        "198.51.100.4",
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
}

#[tokio::test]
async fn confirm_rejects_bodies_that_fail_the_schema() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    for body in [
        json!({}),
        json!({ "token": "", "newPassword": NEW }),
        json!({ "token": 7, "newPassword": NEW }),
        json!({ "token": "rt_x" }),
        json!({ "token": "rt_x", "newPassword": "seven77" }),
        // The password rules (#71 step 2) come before the token (step 3).
        json!({ "token": "rt_x", "newPassword": "p".repeat(MAX_PASSWORD_LEN + 1) }),
    ] {
        let req =
            common::accounts::post_json("/api/auth/recover/confirm", body.clone(), "198.51.100.1");
        let (s, j, text, _) = send(&env.app, req).await;
        assert_eq!(
            (s, j["errorCode"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_request")),
            "{body}"
        );
        // Nothing presented is echoed back.
        assert!(!text.contains("rt_x") && !text.contains(NEW), "{text}");
    }
}
