//! `POST /api/auth/recover` (§4.1.3, lost-conn/ofscp#71): what it answers
//! and when it mails, its limits, the provider without mail, discovery.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::accounts::{env, get};
use common::groups::local_guest;
use common::harness::send;
use common::recovery::{
    FakeMail, account, confirm, env_with_mail, recover, recover_body, token_of,
};
use common::{assert_valid, schema};
use serde_json::{Value, json};
use tower::ServiceExt;

/// The status, headers (but `date`) and body of `POST /api/auth/recover`
/// for `handle`: everything a caller sees.
async fn seen(
    env: &common::accounts::Env,
    handle: &str,
    ip: &str,
) -> (StatusCode, Vec<String>, Vec<u8>) {
    let req: Request<Body> =
        common::accounts::post_json("/api/auth/recover", json!({ "handle": handle }), ip);
    let res = env.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let mut headers: Vec<String> = res
        .headers()
        .iter()
        .filter(|(k, _)| *k != "date")
        .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap()))
        .collect();
    headers.sort();
    let body = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

#[tokio::test]
async fn every_valid_handle_gets_the_same_answer_and_only_a_recoverable_account_gets_mail() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", "alice password", Some("alice@mail.example")).await;
    account(&env, "bob", "bob password", None).await;
    account(&env, "carol", "carol password", Some("carol@mail.example")).await;
    let carol = env
        .state
        .accounts
        .store
        .find_user("carol")
        .await
        .unwrap()
        .unwrap();
    env.state
        .accounts
        .disable_account(&carol, env.state.verifier.now())
        .await
        .unwrap();
    let guest = local_guest(&env).await;
    let guest_handle = guest.actor.split_once('@').unwrap().0.to_owned();

    let unknown = seen(&env, "nobody", "198.51.100.1").await;
    let no_address = seen(&env, "bob", "198.51.100.2").await;
    let disabled = seen(&env, "carol", "198.51.100.3").await;
    let a_guest = seen(&env, &guest_handle, "198.51.100.4").await;
    // Last: once its mail is out, the worker has handled every request
    // before it (one queue, in order).
    let real = seen(&env, "alice", "198.51.100.5").await;
    assert_eq!(real.0, StatusCode::ACCEPTED);
    assert_eq!(serde_json::from_slice::<Value>(&real.2).unwrap(), json!({}));
    for other in [&unknown, &no_address, &disabled, &a_guest] {
        assert_eq!(other, &real);
    }
    let sent = mail.wait_for(1).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "alice@mail.example");
}

#[tokio::test]
async fn a_handle_that_names_no_possible_account_is_a_bad_request() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", "alice password", Some("alice@mail.example")).await;
    for body in [
        json!({}),
        json!({ "handle": 7 }),
        json!({ "handle": "" }),
        json!({ "handle": "Alice" }),
        json!({ "handle": "alice@providera.com" }),
        json!({ "handle": "alice@remote.example" }),
    ] {
        assert!(
            !schema("auth-recover-request.json").is_valid(&body),
            "{body}"
        );
        let (s, j, _, _) = recover_body(&env, body.clone(), "198.51.100.1").await;
        assert_eq!(
            (s, j["errorCode"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_request")),
            "{body}"
        );
        assert_valid(&schema("problem-details.json"), &j);
    }
    // Unknown fields are ignored.
    let (s, j, _, _) = recover_body(
        &env,
        json!({ "handle": "nobody", "future": true }),
        "198.51.100.2",
    )
    .await;
    assert_eq!((s, j), (StatusCode::ACCEPTED, json!({})));
    recover(&env, "alice", "198.51.100.3").await;
    let sent = mail.wait_for(1).await;
    assert_eq!(sent.len(), 1, "a refused request mailed nobody");
}

#[tokio::test]
async fn the_client_limit_depends_on_the_client_alone() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    for n in 0..5 {
        let (s, _, _) = recover(&env, &format!("user{n}"), "198.51.100.1").await;
        assert_eq!(s, StatusCode::ACCEPTED, "{n}");
    }
    for handle in ["user9", "alice"] {
        let (s, j, retry) = recover(&env, handle, "198.51.100.1").await;
        assert_eq!(
            (s, j["errorCode"].as_str()),
            (StatusCode::TOO_MANY_REQUESTS, Some("too_many_requests"))
        );
        assert!(retry.is_some_and(|r| r.parse::<u64>().unwrap() > 0));
    }
    // An invalid handle is refused before any budget is consulted.
    let (s, _, _) = recover(&env, "Alice", "198.51.100.1").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Another client is unaffected.
    let (s, _, _) = recover(&env, "user9", "198.51.100.2").await;
    assert_eq!(s, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn past_the_account_limit_requests_change_nothing() {
    let mail = Arc::new(FakeMail::default());
    let env = env_with_mail(&mail).await;
    account(&env, "alice", "alice password", Some("alice@mail.example")).await;
    account(&env, "dave", "dave password", Some("dave@mail.example")).await;
    for n in 1..=5 {
        let (s, j, _) = recover(&env, "alice", &format!("198.51.100.{n}")).await;
        assert_eq!((s, j), (StatusCode::ACCEPTED, json!({})), "{n}");
    }
    recover(&env, "dave", "198.51.100.9").await;
    let sent = mail.wait_for(4).await;
    let to_alice: Vec<_> = sent
        .iter()
        .filter(|m| m.to == "alice@mail.example")
        .collect();
    assert_eq!(to_alice.len(), 3);
    // The refused requests minted nothing and invalidated nothing: the
    // last mailed link still works.
    let (s, _, _) = confirm(
        &env,
        &token_of(to_alice[2]),
        "new password 2",
        "198.51.100.10",
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn discovery_advertises_recovery_only_with_a_sender() {
    let mail = Arc::new(FakeMail::default());
    let with = env_with_mail(&mail).await;
    let (s, doc, _, _) = send(&with.app, get("/.well-known/ofscp-provider")).await;
    assert_eq!(s, StatusCode::OK);
    assert_valid(&schema("provider-discovery.json"), &doc);
    assert_eq!(
        doc["provider"]["authentication"]["recovery_endpoint"],
        "https://providera.com/api/auth/recover"
    );

    let without = env().await;
    let (_, doc, _, _) = send(&without.app, get("/.well-known/ofscp-provider")).await;
    assert_valid(&schema("provider-discovery.json"), &doc);
    assert!(
        doc["provider"]["authentication"]
            .get("recovery_endpoint")
            .is_none(),
        "{doc}"
    );
}

#[tokio::test]
async fn without_a_sender_recover_is_unavailable_with_no_retry_after() {
    let env = env().await;
    account(&env, "alice", "alice password", Some("alice@mail.example")).await;
    for handle in ["alice", "nobody"] {
        let (s, j, retry) = recover(&env, handle, "198.51.100.1").await;
        assert_eq!(
            (s, j["errorCode"].as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("service_unavailable"))
        );
        assert_eq!(retry, None);
        assert_valid(&schema("problem-details.json"), &j);
    }
    // Still a `400` for a handle that names no account (#71 step 1 first).
    let (s, _, _) = recover(&env, "Alice", "198.51.100.1").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
