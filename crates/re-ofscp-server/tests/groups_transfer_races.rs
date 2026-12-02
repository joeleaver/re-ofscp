//! An owner renaming themselves while an ownership transfer runs (spec
//! §5.7) never locks the group (docs/decisions/0020, "Nicknames"): the
//! rename and the transfer's commit are each one compare-and-set of the
//! group's revision, taking no claim, so neither waits for the other and
//! one that lost retries on a fresh read. Kicks and group edits right after
//! still go through. Over a real rhypedb-server.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, call, create_group, env_with_remotes, id, join, local};
use common::harness::SIGNED_AT;
use common::legacy;
use common::members::{group_with_policy, kick, nickname, set_role};
use re_ofscp_server::groups::model::StoredGroup;
use serde_json::json;

fn now() -> i64 {
    SIGNED_AT.unix_timestamp()
}

async fn open_group(env: &Env, owner: &Party) -> String {
    id(&create_group(env, owner, group_with_policy("group", "open", json!({}))).await)
}

async fn stored(env: &Env, g: &str) -> StoredGroup {
    env.state.groups.store.group(g).await.unwrap().unwrap()
}

/// A transfer of `g` by the old release marks `who` and stalls; `by` kicks
/// them, then renames the group. Neither may be refused for a transfer
/// nobody is running.
async fn kick_marked_then_edit(env: &Env, g: &str, by: &Party, who: &Party, handle: &str) {
    let store = &env.state.groups.store;
    legacy::mark(env, g, &who.id(), "xfr_stalled").await;
    assert_eq!(kick(env, by, g, handle).await, StatusCode::NO_CONTENT);
    assert!(store.member(g, &who.id()).await.unwrap().is_none());
    let path = format!("/api/groups/{g}");
    let (s, p) = call(
        env,
        Some(by),
        "PATCH",
        &path,
        Some(json!({"name": "after"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

#[tokio::test]
async fn an_owner_rename_and_a_transfer_take_no_claim() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;
    let store = &env.state.groups.store;

    // The group's next revision is claimed by an edit that stalled. The
    // claim key's format is claims.rs's `group_key`.
    let read = stored(&env, &g).await;
    let key = format!("group:{g}:{}", read.revision + 1);
    assert!(store.claim(&key, now()).await.unwrap());

    // Alice renames herself, then hands the group to bob: neither waits.
    let (s, m) = nickname(
        &env,
        &alice,
        &g,
        "alice",
        json!({"displayNameOverride": "Ali"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(stored(&env, &g).await.revision, read.revision + 1);
    let (s, m) = set_role(&env, &alice, &g, "bob", "owner").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    let row = store.member(&g, &alice.id()).await.unwrap().unwrap();
    assert_eq!(
        (row.role.as_str(), row.display_name.as_deref()),
        ("admin", Some("Ali")),
        "the former owner's row carries the name"
    );
    let after = stored(&env, &g).await;
    assert_eq!(after.owner, bob.id());
    assert!(after.transfer.is_none());

    kick_marked_then_edit(&env, &g, &bob, &carol, "carol").await;
}

#[tokio::test]
async fn renames_racing_transfers_through_the_routes_never_conflict() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;
    let store = &env.state.groups.store;

    let parties = [(&alice, "alice"), (&bob, "bob")];
    for round in 0..8 {
        let (from, from_ref) = parties[round % 2];
        let (to, to_ref) = parties[(round + 1) % 2];
        let name = format!("n{round}");
        let ((ts, tm), (ns, nm)) = tokio::join!(
            set_role(&env, from, &g, to_ref, "owner"),
            nickname(
                &env,
                from,
                &g,
                from_ref,
                json!({ "displayNameOverride": name })
            ),
        );
        assert_eq!(ts, StatusCode::OK, "round {round}: transfer {tm}");
        assert_eq!(ns, StatusCode::OK, "round {round}: rename {nm}");
        assert_eq!(stored(&env, &g).await.owner, to.id());
        // Before the handover or after it, the rename ends on the row the
        // former owner holds now.
        let row = store.member(&g, &from.id()).await.unwrap().unwrap();
        assert_eq!(
            row.display_name.as_deref(),
            Some(name.as_str()),
            "round {round}"
        );
    }

    kick_marked_then_edit(&env, &g, &alice, &carol, "carol").await;
}
