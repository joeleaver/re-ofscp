//! Requests against the contact, block and DM-preference endpoints
//! (tests/contacts*.rs, tests/blocks.rs), every contact answer checked
//! against the spec schemas.

use axum::http::StatusCode;
use futures_util::{StreamExt, stream};
use re_ofscp_server::blocks::store::{BlockStore, Created as BlockCreated};
use re_ofscp_server::contacts::store::{Created, PairStore};
use re_ofscp_types::Actor;
use serde_json::{Value, json};

use super::groups::{Env, Party, call};
use super::harness::SIGNED_AT;
use super::my_groups::segment;
use super::{assert_valid, schema};

/// `s` as a canonical actor.
pub fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

/// Seed `n` pending rows straight into the store, `rows(i)` giving the
/// asker and the asked of row `i`, as other providers' users' requests
/// (or a raced state) would leave them.
pub async fn seed(env: &Env, n: usize, rows: impl Fn(usize) -> (Actor, Actor)) {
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

/// The contacts endpoint.
pub const CONTACTS: &str = "/api/me/contacts";
/// The federation contacts endpoint.
pub const FEDERATION: &str = "/api/federation/contacts";

/// `POST /api/me/contacts` of `user` as `by`; a `Contact` answer is
/// checked against the schema.
pub async fn ask(env: &Env, by: &Party, user: &str) -> (StatusCode, Value) {
    let (s, b) = call(
        env,
        Some(by),
        "POST",
        CONTACTS,
        Some(json!({ "user": user })),
    )
    .await;
    if s.is_success() {
        assert_valid(&schema("contact.json"), &b);
    }
    (s, b)
}

/// `POST /api/me/contacts/{user}/accept` as `by`.
pub async fn accept(env: &Env, by: &Party, user: &str) -> (StatusCode, Value) {
    let path = format!("{CONTACTS}/{}/accept", segment(user));
    let (s, b) = call(env, Some(by), "POST", &path, None).await;
    if s.is_success() {
        assert_valid(&schema("contact.json"), &b);
    }
    (s, b)
}

/// `DELETE /api/me/contacts/{user}` as `by`; the status.
pub async fn remove(env: &Env, by: &Party, user: &str) -> StatusCode {
    let path = format!("{CONTACTS}/{}", segment(user));
    call(env, Some(by), "DELETE", &path, None).await.0
}

/// `POST /api/federation/contacts` signed by `by`.
pub async fn event(
    env: &Env,
    by: &Party,
    action: &str,
    from: &str,
    to: &str,
) -> (StatusCode, Value) {
    let body = json!({ "action": action, "from": from, "to": to });
    let (s, b) = call(env, Some(by), "POST", FEDERATION, Some(body)).await;
    if s == StatusCode::OK || s == StatusCode::CREATED {
        assert_valid(&schema("contact.json"), &b);
    }
    (s, b)
}

/// `GET /api/me/contacts` as `by`, checked against the schema; the
/// contacts.
pub async fn list(env: &Env, by: &Party) -> Vec<Value> {
    let (s, body) = call(env, Some(by), "GET", CONTACTS, None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_valid(&schema("contacts-response.json"), &body);
    assert_eq!(body["metadata"], json!([]));
    body["contacts"].as_array().unwrap().clone()
}

/// `(user, state, direction)` of each of `by`'s contacts, in list order.
pub async fn states(env: &Env, by: &Party) -> Vec<(String, String, String)> {
    list(env, by)
        .await
        .iter()
        .map(|c| {
            (
                c["user"].as_str().unwrap().to_owned(),
                c["state"].as_str().unwrap().to_owned(),
                c["direction"].as_str().unwrap_or("-").to_owned(),
            )
        })
        .collect()
}

/// One expected `(user, state, direction)`.
pub fn entry(user: &str, state: &str, direction: &str) -> (String, String, String) {
    (user.to_owned(), state.to_owned(), direction.to_owned())
}

/// `PUT /api/me/blocks/{user}` as `by`; a `Block` answer is checked
/// against the schema.
pub async fn block(env: &Env, by: &Party, user: &str) -> (StatusCode, Value) {
    let path = format!("/api/me/blocks/{}", segment(user));
    let (s, b) = call(env, Some(by), "PUT", &path, None).await;
    if s.is_success() {
        assert_valid(&schema("block.json"), &b);
    }
    (s, b)
}

/// Seed `n` blocks by `owner` straight into the store, `blocked(i)` giving
/// the actor of block `i`.
pub async fn seed_blocks(env: &Env, owner: &Actor, n: usize, blocked: impl Fn(usize) -> Actor) {
    let store = BlockStore::new(env.state.db.clone());
    let now = SIGNED_AT.unix_timestamp();
    let store = &store;
    stream::iter((0..n).map(blocked))
        .for_each_concurrent(32, |actor| async move {
            let made = store.create(owner, &actor, now).await.unwrap();
            assert!(matches!(made, BlockCreated::Written(_)));
        })
        .await;
}

/// `DELETE /api/me/blocks/{user}` as `by`; the status.
pub async fn unblock(env: &Env, by: &Party, user: &str) -> StatusCode {
    let path = format!("/api/me/blocks/{}", segment(user));
    call(env, Some(by), "DELETE", &path, None).await.0
}

/// The users `by` has blocked, newest first.
pub async fn blocks(env: &Env, by: &Party) -> Vec<String> {
    let (s, body) = call(env, Some(by), "GET", "/api/me/blocks", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_valid(&schema("blocks-response.json"), &body);
    assert_eq!(body["metadata"], json!([]));
    body["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["user"].as_str().unwrap().to_owned())
        .collect()
}

/// `who`'s presence as `viewer` sees it.
pub async fn presence(env: &Env, viewer: &Party, who: &str) -> Value {
    let path = format!("/api/users/{}/presence", segment(who));
    let (s, p) = call(env, Some(viewer), "GET", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    p
}

/// Give `who` a presence status, visible to those `visibility` admits.
pub async fn status_for(env: &Env, who: &Party, visibility: &str) {
    let body = json!({"availability": "away", "status": "here"});
    let (s, b) = call(env, Some(who), "PUT", "/api/me/presence", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let body = json!({ "presenceVisibility": visibility });
    let (s, b) = call(env, Some(who), "PUT", "/api/me/privacy", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}
