//! Requests against the §5.7 membership endpoints
//! (tests/groups_membership.rs, tests/groups_member_edits.rs,
//! tests/ws_members.rs).

use axum::http::StatusCode;
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_types::Actor;
use serde_json::{Value, json};

use super::groups::{Env, Party, call};

/// `POST /api/groups/{group}/join` as `who`, with `body`.
pub async fn join_http(
    env: &Env,
    who: &Party,
    group: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call(
        env,
        Some(who),
        "POST",
        &format!("/api/groups/{group}/join"),
        body,
    )
    .await
}

/// `GET /api/groups/{group}/members{query}` as `who`.
pub async fn members(
    env: &Env,
    who: Option<&Party>,
    group: &str,
    query: &str,
) -> (StatusCode, Value) {
    call(
        env,
        who,
        "GET",
        &format!("/api/groups/{group}/members{query}"),
        None,
    )
    .await
}

/// Every member of `group` as `(user, role)`, newest first, read as `who`.
pub async fn roster(env: &Env, who: &Party, group: &str) -> Vec<(String, String)> {
    let (s, page) = members(env, Some(who), group, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["user"].as_str().unwrap().to_owned(),
                m["role"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// `PATCH /api/groups/{group}/members/{user_ref}` to `role`, as `by`.
pub async fn set_role(
    env: &Env,
    by: &Party,
    group: &str,
    user_ref: &str,
    role: &str,
) -> (StatusCode, Value) {
    let path = format!("/api/groups/{group}/members/{user_ref}");
    call(env, Some(by), "PATCH", &path, Some(json!({ "role": role }))).await
}

/// `DELETE /api/groups/{group}/members/{user_ref}` as `by`.
pub async fn kick(env: &Env, by: &Party, group: &str, user_ref: &str) -> StatusCode {
    let path = format!("/api/groups/{group}/members/{user_ref}");
    call(env, Some(by), "DELETE", &path, None).await.0
}

/// `PATCH .../members/{user_ref}/display-name` with `body`, as `by`.
pub async fn nickname(
    env: &Env,
    by: &Party,
    group: &str,
    user_ref: &str,
    body: Value,
) -> (StatusCode, Value) {
    let path = format!("/api/groups/{group}/members/{user_ref}/display-name");
    call(env, Some(by), "PATCH", &path, Some(body)).await
}

/// `POST /api/groups/{group}/leave` as `who`.
pub async fn leave(env: &Env, who: &Party, group: &str) -> StatusCode {
    call(
        env,
        Some(who),
        "POST",
        &format!("/api/groups/{group}/leave"),
        None,
    )
    .await
    .0
}

/// A group body of `tier` and `join_policy`, with any `extra` fields.
pub fn group_with_policy(tier: &str, join_policy: &str, extra: Value) -> Value {
    let mut body = json!({ "name": "G", "tier": tier, "joinPolicy": join_policy });
    if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        b.extend(e.clone());
    }
    body
}

/// Write a pending membership row with `role` straight to the database, as
/// a join recorded before rows carried their join's id. `false` if `actor`
/// has a row there already.
pub async fn write_row(env: &Env, group: &str, actor: &Actor, role: &str, now: i64) -> bool {
    let q = Ql::new("Membership.create({ key: ")
        .str(&row_key(group, actor))
        .raw(", group_id: ")
        .str(group)
        .raw(", actor: ")
        .actor(&actor.to_string())
        .raw(", role: ")
        .str(role)
        .raw(", status: \"pending\", joined_at: ")
        .unix_seconds(now)
        .raw(", updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    match env.state.db.execute(&q).await {
        Ok(()) => true,
        Err(DbError::Conflict(_) | DbError::Contended(_)) => false,
        Err(e) => panic!("writing a membership row failed: {e}"),
    }
}

/// Make a pending membership row active, whichever join wrote it. `false`
/// if there is none.
pub async fn activate_row(env: &Env, group: &str, actor: &Actor) -> bool {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&row_key(group, actor))
        .raw(" && .status == \"pending\").update({ status: \"active\" })");
    let written = env.state.db.write_one_object(&q).await.unwrap();
    !written.into_objects().is_empty()
}

/// Write an active membership row straight to the database: no announcement,
/// no limit, and a pending request left as it is.
pub async fn write_active_row(env: &Env, group: &str, actor: &Actor, role: &str, now: i64) {
    assert!(write_row(env, group, actor, role, now).await);
    assert!(activate_row(env, group, actor).await);
}

/// Hide a group as its deletion does first, and stop there.
pub async fn mark_deleting(env: &Env, group: &str) {
    let store = &env.state.groups.store;
    let read = store.group(group).await.unwrap().unwrap();
    assert!(store.mark_deleting(&read).await.unwrap());
}

/// Delete a membership row, whatever its status, announcing nothing.
pub async fn delete_row(env: &Env, group: &str, actor: &Actor) {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&row_key(group, actor))
        .raw(").delete()");
    env.state.db.write_one_object(&q).await.unwrap();
}

/// Set `actor`'s role in `group` straight in the database, behind the
/// server's back: nothing is announced, and the row keeps its version, as
/// a write no request made.
pub async fn set_row_role(env: &Env, group: &str, actor: &Actor, role: &str) {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&row_key(group, actor))
        .raw(").update({ role: ")
        .str(role)
        .raw(" })");
    env.state.db.write_one_object(&q).await.unwrap();
}

/// A membership row's key, as `groups/row_write.rs` writes it.
fn row_key(group: &str, actor: &Actor) -> String {
    format!("{group} {actor}")
}

/// Save `who`'s privacy settings (`PUT /api/me/privacy`, §6.6) with the
/// fields of `body`; panics unless `200`.
pub async fn set_privacy(env: &Env, who: &Party, body: Value) {
    let (s, saved) = call(env, Some(who), "PUT", "/api/me/privacy", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{saved}");
}
