//! Direct messages (§7.4, §6.9) against the provider: the send, pointer,
//! consent and read routes (tests/dms_*.rs).

use axum::http::StatusCode;
use re_ofscp_types::Actor;
use serde_json::{Value, json};

use super::groups::{Env, Party, call};

/// The `dmId` of `a` and `b`.
pub fn dm(a: &Party, b: &Party) -> String {
    ofscp_core::dm_id(&a.id(), &b.id()).to_string()
}

/// The `dmId` of two actors given as text.
pub fn dm_of(a: &str, b: &str) -> String {
    let p = |s: &str| Actor::parse_canonical(s).unwrap();
    ofscp_core::dm_id(&p(a), &p(b)).to_string()
}

/// A DM body with `clientMessageId` `cid`, text `text` and `to`.
pub fn body(cid: &str, to: Option<&Party>, text: &str) -> Value {
    let mut b = json!({
        "clientMessageId": cid,
        "content": {"mime": "text/plain", "text": text},
    });
    if let Some(to) = to {
        b["to"] = json!(to.actor);
    }
    b
}

/// `POST /api/federation/dms/{dmId}/messages` as `by` with `body`.
pub async fn post(env: &Env, by: Option<&Party>, dm_id: &str, body: Value) -> (StatusCode, Value) {
    let path = format!("/api/federation/dms/{dm_id}/messages");
    call(env, by, "POST", &path, Some(body)).await
}

/// `from` sends `to` the text `text` (with `to` named); status and body.
pub async fn send(
    env: &Env,
    from: &Party,
    to: &Party,
    cid: &str,
    text: &str,
) -> (StatusCode, Value) {
    post(env, Some(from), &dm(from, to), body(cid, Some(to), text)).await
}

/// As [`send`], panicking unless `201`; the message.
pub async fn sent(env: &Env, from: &Party, to: &Party, cid: &str, text: &str) -> Value {
    let (s, m) = send(env, from, to, cid, text).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    m
}

/// `GET /api/me/dms` as `by`, with `query` (e.g. `?limit=2`).
pub async fn list(env: &Env, by: &Party, query: &str) -> (StatusCode, Value) {
    call(env, Some(by), "GET", &format!("/api/me/dms{query}"), None).await
}

/// `by`'s conversation `dm_id` from `GET /api/me/dms`, if listed.
pub async fn listed(env: &Env, by: &Party, dm_id: &str) -> Option<Value> {
    let (s, page) = list(env, by, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == dm_id)
        .cloned()
}

/// `POST /api/me/dms/{dmId}/{action}` (`accept` or `decline`) as `by`.
pub async fn consent(env: &Env, by: &Party, dm_id: &str, action: &str) -> (StatusCode, Value) {
    let path = format!("/api/me/dms/{dm_id}/{action}");
    call(env, Some(by), "POST", &path, None).await
}

/// `PUT /api/me/dms/{dmId}` as `by` with `body`.
pub async fn pointer(env: &Env, by: &Party, dm_id: &str, body: Value) -> (StatusCode, Value) {
    call(
        env,
        Some(by),
        "PUT",
        &format!("/api/me/dms/{dm_id}"),
        Some(body),
    )
    .await
}

/// `GET /api/dms/{dmId}/messages{rest}` as `by`.
pub async fn read(env: &Env, by: Option<&Party>, dm_id: &str, rest: &str) -> (StatusCode, Value) {
    let path = format!("/api/dms/{dm_id}/messages{rest}");
    call(env, by, "GET", &path, None).await
}

/// The ids of a page's items, in order.
pub fn ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_owned())
        .collect()
}

/// `who` sets their DM settings to `allow` and `others`.
pub async fn settings(env: &Env, who: &Party, allow: &str, others: &str) {
    let body = json!({"allow": allow, "others": others});
    let (s, b) = call(env, Some(who), "PUT", "/api/me/dm-settings", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// Assert a problem+json answer with `status` and `errorCode` `code`.
pub fn problem(got: &(StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!(got.0, status, "{}", got.1);
    assert_eq!(got.1["errorCode"], code, "{}", got.1);
}

/// `owner` blocks `who`; panics unless it succeeds.
pub async fn block_of(env: &Env, owner: &Party, who: &Party) {
    let (s, b) = super::contacts::block(env, owner, &who.actor).await;
    assert!(s.is_success(), "{b}");
}

/// The two prefixes every DM write is served under (§7.4 *Write paths*).
pub const WRITE_PREFIXES: [&str; 2] = ["/api/dms", "/api/federation/dms"];

/// Where a DM write goes: `{prefix}/{dmId}/messages/{message}{rest}`.
pub struct Target<'a> {
    /// One of [`WRITE_PREFIXES`].
    pub prefix: &'a str,
    /// The conversation.
    pub dm_id: &'a str,
    /// The message.
    pub message: &'a str,
}

impl Target<'_> {
    /// `method` on the message's path plus `rest` as `by`, with `body`.
    pub async fn call(
        &self,
        env: &Env,
        by: &Party,
        method: &str,
        rest: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let path = format!(
            "{}/{}/messages/{}{rest}",
            self.prefix, self.dm_id, self.message
        );
        call(env, Some(by), method, &path, body).await
    }
}

/// A `MessageUpdate` setting the text to `text`.
pub fn edit_text(text: &str) -> Value {
    json!({"content": {"mime": "text/plain", "text": text}})
}
