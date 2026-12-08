//! Recovery's rate limits (spec §4.1.3, §4.1.5, lost-conn/ofscp#71;
//! docs/decisions/0033): per client they answer `429` whatever the handle;
//! per account, per address and provider-wide they are silent.

mod common;

use axum::http::StatusCode;
use common::recovery::*;

/// A client's recover budget (5 at once) runs out the same way for real and
/// unknown handles, with `Retry-After`; another client is unaffected.
#[tokio::test]
async fn the_per_client_limit_does_not_depend_on_the_handle() {
    let (env, _) = mail_env().await;
    register(&env, "alice", Some("alice@mail.example"), "10.6.0.1").await;
    for i in 0..5 {
        let handle = if i % 2 == 0 { "alice" } else { "nobody" };
        let (s, _, _, _) = recover(&env, handle, "10.6.1.1").await;
        assert_eq!(s, StatusCode::ACCEPTED);
    }
    for handle in ["alice", "nobody", "carol"] {
        let (s, j, _, retry) = recover(&env, handle, "10.6.1.1").await;
        assert_problem(s, &j, StatusCode::TOO_MANY_REQUESTS, "too_many_requests");
        assert!(retry.is_some());
    }
    let (s, _, _, _) = recover(&env, "alice", "10.6.1.2").await;
    assert_eq!(s, StatusCode::ACCEPTED);
    settle(&env).await;
}

/// An account gets at most 3 mails at once, however many clients ask; the
/// rest are answered `202` and counted, not sent.
#[tokio::test]
async fn the_per_account_cap_is_silent() {
    let (env, mail) = mail_env().await;
    register(&env, "alice", Some("alice@mail.example"), "10.7.0.1").await;
    for i in 0..5 {
        let (s, _, text, _) = recover(&env, "alice", &format!("10.7.1.{i}")).await;
        assert_eq!((s, text.as_str()), (StatusCode::ACCEPTED, "{}"));
        settle(&env).await;
    }
    assert_eq!(mail.sent().len(), 3);
    assert_eq!(env.state.recovery.capped(), 2);
}

/// Several accounts sharing one mailbox share its cap.
#[tokio::test]
async fn the_per_address_cap_spans_accounts() {
    let (env, mail) = mail_env().await;
    for (i, handle) in ["one", "two", "three", "four"].iter().enumerate() {
        register(
            &env,
            handle,
            Some("shared@mail.example"),
            &format!("10.8.0.{i}"),
        )
        .await;
    }
    for (i, handle) in ["one", "two", "three", "four"].iter().enumerate() {
        let (s, _, _, _) = recover(&env, handle, &format!("10.8.1.{i}")).await;
        assert_eq!(s, StatusCode::ACCEPTED);
        settle(&env).await;
    }
    assert_eq!(mail.sent().len(), 3);
    assert_eq!(env.state.recovery.capped(), 1);
}

/// Confirm is charged per client too (§4.1.5): a client guessing tokens is
/// stopped at its auth budget of 10.
#[tokio::test]
async fn confirm_is_rate_limited_per_client() {
    let (env, _) = mail_env().await;
    for _ in 0..10 {
        let (s, j, _) = confirm(&env, "rt_guess", "a brand new passphrase", "10.9.0.1").await;
        assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");
    }
    let (s, j, _) = confirm(&env, "rt_guess", "a brand new passphrase", "10.9.0.1").await;
    assert_problem(s, &j, StatusCode::TOO_MANY_REQUESTS, "too_many_requests");
}
