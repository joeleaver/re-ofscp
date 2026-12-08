//! A password reset takes effect as one step (spec §4.1.3; docs/decisions/
//! 0033): no key or bootstrap token issued under the old password outlives
//! it, whatever runs concurrently and wherever the reset stops.
//!
//! The reset's one write (new hash plus a fresh credential stamp) is the
//! commit point. These tests reproduce the interleavings and failure
//! points around it directly against the stores, the way the racing
//! requests would leave them.

mod common;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::accounts::*;
use common::harness::*;
use common::recovery::*;
use ed25519_dalek::SigningKey;
use re_ofscp_server::accounts::User;
use re_ofscp_server::accounts::keys::LOCAL_KEY_TTL_SECS;
use re_ofscp_server::signing::Clock as _;
use serde_json::Value;

const OLD_PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "a brand new passphrase";

/// `GET /api/auth/device-keys` signed by `key` (`key_id`) as alice.
async fn list_as_alice(env: &Env, key: &SigningKey, key_id: &str) -> (StatusCode, Value) {
    let req = signed(
        key,
        "alice@providera.com",
        key_id,
        "GET",
        "/api/auth/device-keys",
        "",
        NOW,
    );
    let (s, j, _, _) = send(&env.app, req).await;
    (s, j)
}

/// Alice's account as stored now.
async fn alice(env: &Env) -> User {
    env.state
        .accounts
        .store
        .find_user("alice")
        .await
        .unwrap()
        .unwrap()
}

/// The number of keys alice publishes (§4.6).
async fn published(env: &Env) -> usize {
    let (s, keys, _, _) = send(&env.app, get("/.well-known/ofscp/users/alice/keys")).await;
    assert_eq!(s, StatusCode::OK, "{keys}");
    keys["keys"].as_array().unwrap().len()
}

/// Reset alice's password through the confirm endpoint, with a token an
/// admin issued.
async fn reset_alice(env: &Env) {
    let now = env.state.verifier.now();
    let issued = env
        .state
        .recovery
        .issue_for_admin("alice", "root", now)
        .await
        .unwrap();
    let (s, _, text) = confirm(env, &issued.token, NEW_PASSWORD, "10.20.9.9").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{text}");
}

/// A login that verified the old password before the reset, but issues its
/// bootstrap token after the reset revoked the outstanding ones, holds a
/// token bound to the old credential stamp: registration refuses it exactly
/// as it refuses an unknown token.
#[tokio::test]
async fn a_login_answered_after_a_reset_cannot_register_a_key() {
    let (env, _) = mail_env().await;
    register(&env, "alice", Some("alice@mail.example"), "10.20.0.1").await;
    // The login reads the account (and verifies the old password) ...
    let read_by_login = alice(&env).await;
    // ... the reset runs meanwhile ...
    reset_alice(&env).await;
    // ... and the login then issues its token from what it read.
    let now = env.state.verifier.now();
    let late = env
        .state
        .accounts
        .tokens
        .issue("alice", &read_by_login.credential_stamp, now)
        .unwrap();
    let (s, refused) = register_key(&env, &late, &new_key(), "10.20.0.2").await;
    let (_, unknown) = register_key(&env, "bt_unknown", &new_key(), "10.20.0.3").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused, unknown, "indistinguishable from an unknown token");
    assert_eq!(published(&env).await, 0);

    // A login under the new password registers as usual.
    let (s, j, _) = login(&env, "alice", NEW_PASSWORD, "10.20.0.4").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let boot = j["bootstrap_token"].as_str().unwrap();
    let (s, j) = register_key(&env, boot, &new_key(), "10.20.0.5").await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    assert_eq!(published(&env).await, 1);
}

/// A registration that checked its token before the reset and inserts its
/// key after it writes the old stamp on the key, so the key never
/// verifies, is never published, and the next login marks it revoked.
#[tokio::test]
async fn a_key_inserted_after_a_reset_under_the_old_stamp_never_verifies() {
    let (env, _) = mail_env().await;
    register(&env, "alice", Some("alice@mail.example"), "10.21.0.1").await;
    let checked_by_registration = alice(&env).await;
    reset_alice(&env).await;
    let device = new_key();
    let now = env.state.verifier.now();
    let store = &env.state.accounts.store;
    let key = store
        .add_device_key(
            &checked_by_registration,
            &B64.encode(device.verifying_key().to_bytes()),
            "Ed25519",
            "late",
            now,
        )
        .await
        .unwrap();

    let (s, j) = list_as_alice(&env, &device, &key.key_id).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{j}");
    assert_eq!(published(&env).await, 0);

    let (s, j, _) = login(&env, "alice", NEW_PASSWORD, "10.21.0.2").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    assert!(
        !store.revoke_key("alice", &key.key_id, now).await.unwrap(),
        "marked revoked by the login"
    );
}

/// The confirm step stops right after its commit point, or another
/// process made it: the stored write alone already kills the old keys
/// (within the key cache's TTL) and the outstanding bootstrap token, and
/// the next login tidies the rows.
#[tokio::test]
async fn a_reset_that_stops_after_storing_the_password_fails_closed() {
    let (env, _) = mail_env().await;
    let boot = register(&env, "alice", Some("alice@mail.example"), "10.22.0.1").await;
    let device = new_key();
    let (s, j) = register_key(&env, &boot, &device, "10.22.0.1").await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    let key_id = j["key_id"].as_str().unwrap().to_owned();
    let (s, j) = list_as_alice(&env, &device, &key_id).await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let (_, j, _) = login(&env, "alice", OLD_PASSWORD, "10.22.0.2").await;
    let unused = j["bootstrap_token"].as_str().unwrap().to_owned();

    // Only the commit point runs: Recovery::confirm's write, then nothing.
    let accounts = &env.state.accounts;
    let phc = accounts.passwords.hash(NEW_PASSWORD).await.unwrap();
    assert!(accounts.store.set_password("alice", &phc).await.unwrap());
    // Nothing in memory is touched: the key stays cached and the
    // bootstrap token outstanding, as in a process that never heard of
    // the reset. The cached key is relied on for at most its TTL
    // (tests/recovery_revocation.rs covers live connections).
    let start = env.clock.now();
    env.clock
        .set(start + time::Duration::seconds(LOCAL_KEY_TTL_SECS));

    let (s, j) = list_as_alice(&env, &device, &key_id).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{j}");
    assert_eq!(published(&env).await, 0);
    let (s, j) = register_key(&env, &unused, &new_key(), "10.22.0.3").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{j}");
    let (s, _, _) = login(&env, "alice", OLD_PASSWORD, "10.22.0.4").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The next login marks the dead key revoked.
    let (s, j, _) = login(&env, "alice", NEW_PASSWORD, "10.22.0.5").await;
    assert_eq!(s, StatusCode::OK, "{j}");
    let now = env.state.verifier.now();
    assert!(
        !accounts
            .store
            .revoke_key("alice", &key_id, now)
            .await
            .unwrap(),
        "marked revoked by the login"
    );
}
