//! Joins and redemptions held at a chosen statement (`gated.rs`), for
//! tests/groups_join_races.rs and tests/groups_removal_races.rs.

use std::time::Duration;

use axum::http::StatusCode;
use re_ofscp_server::groups::invites::Redeemed;
use re_ofscp_server::groups::ops::GroupError;
use serde_json::{Value, json};

use super::gated::{Gated, Held};
use super::groups::{Env, Party, call, create_group, id};
use super::invites::{create_invite, token};
use super::members::group_with_policy;

/// Writes a join's pending row.
pub const CREATE: &str = "Membership.create(";
/// Makes it active: the only write guarded on a row being `pending`
/// (`row_write.rs`, J4).
pub const ACTIVATE: &str = "\"pending\").update({ transfer_id: ";
/// Reads a group.
pub const GROUP_READ: &str = "Group.filter(";

/// What `task` answers, in bounded time.
pub async fn done<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the join never ended")
        .unwrap()
}

/// A group of `owner` with the role `editor`.
pub async fn group(env: &Env, owner: &Party, tier: &str, policy: &str) -> String {
    let extra = json!({"roles": [{"name": "editor"}]});
    id(&create_group(env, owner, group_with_policy(tier, policy, extra)).await)
}

/// Change group `g`.
pub async fn patch(env: &Env, owner: &Party, g: &str, body: Value) {
    let path = format!("/api/groups/{g}");
    let (s, b) = call(env, Some(owner), "PATCH", &path, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// The state a redemption of a `maxUses: 1` invite by bob is in once held
/// at the last check of what admits it, past its activation.
pub async fn held_at_the_final_check(
    env: &Env,
    olive: &Party,
    bob: &Party,
) -> (String, String, Gated, Held, Redeeming) {
    let g = group(env, olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(env, olive, &g, terms).await;
    let mut gated = Gated::new(env, ACTIVATE).await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let activation = gated.held().await;
    gated.hold(Some(GROUP_READ));
    drop(activation);
    let read = gated.held().await;
    (g, token(&inv), gated, read, redeeming)
}

/// A redemption under way.
pub type Redeeming = tokio::task::JoinHandle<Result<Redeemed, GroupError>>;
