//! The contact caps (docs/decisions/0028 *Caps*), on a real
//! rhypedb-server: an asker over their own caps gets `409`, and an asked
//! user who is full refuses with `403 contact_refused`. Rows are seeded
//! straight into the store, as other providers' users' requests would be.

mod common;

use axum::http::StatusCode;
use common::contacts::{ask, list};
use common::groups::{Env, env_with_remotes, local};
use common::harness::SIGNED_AT;
use futures_util::{StreamExt, stream};
use re_ofscp_server::contacts::store::{Created, PairStore};
use re_ofscp_server::contacts::{MAX_CONTACTS, MAX_INCOMING_PENDING, MAX_OUTGOING_PENDING};
use re_ofscp_types::Actor;
use serde_json::Value;

fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

/// Seed `n` pending rows: `asker(i)` asking `asked(i)`.
async fn seed(env: &Env, n: usize, rows: impl Fn(usize) -> (Actor, Actor)) {
    let store = PairStore::new(env.state.db.clone());
    let now = SIGNED_AT.unix_timestamp();
    let store = &store;
    stream::iter((0..n).map(rows))
        .for_each_concurrent(32, |(asker, asked)| async move {
            let made = store.create(&asker, &asked, now).await.unwrap();
            assert!(matches!(made, Created::Written(_)));
        })
        .await;
}

fn assert_problem(status: StatusCode, body: &Value, want: StatusCode, code: &str) {
    assert_eq!(status, want, "{body}");
    assert_eq!(body["errorCode"], code, "{body}");
}

#[tokio::test]
async fn outgoing_requests_are_capped_exactly() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let me = actor("alice@providera.com");
    seed(&env, MAX_OUTGOING_PENDING - 1, |i| {
        (me.clone(), actor(&format!("user{i}@b.example")))
    })
    .await;
    // The last one allowed, then no more.
    assert_eq!(
        ask(&env, &alice, "last@b.example").await.0,
        StatusCode::CREATED
    );
    let (s, b) = ask(&env, &alice, "over@b.example").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    assert_eq!(list(&env, &alice).await.len(), MAX_OUTGOING_PENDING);
}

#[tokio::test]
async fn a_user_with_the_most_incoming_requests_refuses_more() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let them = actor("bob@providera.com");
    seed(&env, MAX_INCOMING_PENDING, |i| {
        (actor(&format!("user{i}@b.example")), them.clone())
    })
    .await;
    let (s, b) = ask(&env, &alice, "bob@providera.com").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");
    assert!(list(&env, &alice).await.is_empty());
    assert_eq!(list(&env, &bob).await.len(), MAX_INCOMING_PENDING);
}

#[tokio::test]
async fn the_total_is_capped_for_asker_and_asked() {
    let env = env_with_remotes(&[]).await;
    let carol = local(&env, "carol").await;
    local(&env, "dave").await;
    let erin = local(&env, "erin").await;
    // Carol holds the most rows, all of them asked of her.
    let c = actor("carol@providera.com");
    seed(&env, MAX_CONTACTS, |i| {
        (actor(&format!("user{i}@b.example")), c.clone())
    })
    .await;
    let (s, b) = ask(&env, &carol, "erin@providera.com").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    assert!(
        b["detail"].as_str().unwrap().contains("most contacts"),
        "{b}"
    );
    // Dave holds the most too, all of them his own requests: asked, he
    // refuses (his incoming count is zero, so the total is what refuses).
    let d = actor("dave@providera.com");
    seed(&env, MAX_CONTACTS, |i| {
        (d.clone(), actor(&format!("peer{i}@b.example")))
    })
    .await;
    let (s, b) = ask(&env, &erin, "dave@providera.com").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");
    assert!(list(&env, &erin).await.is_empty());
}
