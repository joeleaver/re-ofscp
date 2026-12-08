//! Deploying the repository's schema over a database populated under the
//! one production ran before it: rhypedb applies the change when it opens
//! the data, and the rows written before it still read.
//!
//! `fixtures/schema-81e8cb1.rhype` is `schema.rhype` at that commit, before
//! `Membership.join_id`, `KnownProvider` and the discovery feed.

mod common;

use std::path::PathBuf;

use axum::http::StatusCode;
use common::accounts::{Env, EnvOptions, env_with};
use common::groups::{Party, create_channel, create_group, group_body, id, local};
use common::harness::SIGNED_AT;
use common::invites::rows_of_group;
use common::members::{
    group_with_policy, join_http, kick, leave, roster, write_active_row, write_row,
};
use common::messages::call;
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::PENDING_TTL;
use serde_json::json;

/// A group of olive's with bob an active member and carol a pending one,
/// as a database under the old schema holds them, then the new schema.
struct Upgraded {
    env: Env,
    olive: Party,
    bob: Party,
    carol: Party,
    g: String,
}

async fn upgraded() -> Upgraded {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut env = env_with(EnvOptions {
        schema: Some(fixtures.join("schema-81e8cb1.rhype")),
        ..Default::default()
    })
    .await;
    let olive = local(&env, "olive").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let body = group_with_policy("group", "open", json!({"roles": [{"name": "editor"}]}));
    let g = id(&create_group(&env, &olive, body).await);
    let now = SIGNED_AT.unix_timestamp();
    write_active_row(&env, &g, &bob.id(), "editor", now).await;
    assert!(write_row(&env, &g, &carol.id(), "editor", now).await);
    // It is the old schema: no row can be written that names its join. (A
    // filter on a field the schema does not have matches nothing instead.)
    let named = || {
        Ql::new("Membership.create({ key: \"k\", group_id: \"grp_probe\", actor: ")
            .str("probe@providera.com")
            .raw(", role: \"member\", status: \"pending\", joined_at: ")
            .unix_seconds(now)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(", join_id: \"join_1\" })")
    };
    let refused = env.state.db.execute(&named()).await;
    assert!(refused.is_err(), "{refused:?}");

    env.server.upgrade();
    // A read reconnects; a write over a connection the restart closed fails.
    assert!(env.state.groups.store.group(&g).await.unwrap().is_some());
    env.state.db.execute(&named()).await.unwrap();
    Upgraded {
        env,
        olive,
        bob,
        carol,
        g,
    }
}

#[tokio::test]
async fn memberships_written_before_the_upgrade_still_read_and_end() {
    let Upgraded {
        env,
        olive,
        bob,
        carol,
        g,
    } = upgraded().await;
    let store = &env.state.groups.store;
    let row = store.member_row(&g, &bob.id()).await.unwrap().unwrap();
    assert_eq!((row.role.as_str(), row.active), ("editor", true));
    let row = store.member_row(&g, &carol.id()).await.unwrap().unwrap();
    assert_eq!((row.role.as_str(), row.active), ("editor", false));
    // Only the active one is a membership.
    let names = roster(&env, &olive, &g).await;
    let want = [(&olive, "owner"), (&bob, "editor")];
    assert_eq!(
        names,
        want.map(|(who, role)| (who.actor.clone(), role.to_owned()))
    );

    assert_eq!(leave(&env, &bob, &g).await, StatusCode::NO_CONTENT);
    assert!(store.member_row(&g, &bob.id()).await.unwrap().is_none());
    let (s, b) = join_http(&env, &bob, &g, None).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["role"], "member", "{b}");
}

/// A pending row with no join's id is no join's: none activates it or takes
/// it back. It is no membership to leave or to be kicked from, and holds
/// off a join until it expires, as any pending row does.
#[tokio::test]
async fn a_pending_row_written_before_the_upgrade_only_expires() {
    let Upgraded {
        env,
        olive,
        carol,
        g,
        ..
    } = upgraded().await;
    let groups = &env.state.groups;
    let before = groups.store.member_row(&g, &carol.id()).await.unwrap();
    assert!(before.is_some());
    let now = SIGNED_AT.unix_timestamp();

    let (s, b) = join_http(&env, &carol, &g, None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(leave(&env, &carol, &g).await, StatusCode::NOT_FOUND);
    let kicked = kick(&env, &olive, &g, "carol").await;
    assert_eq!(kicked, StatusCode::NOT_FOUND);
    groups.sweep(now).await.unwrap();
    let after = groups.store.member_row(&g, &carol.id()).await.unwrap();
    assert_eq!(after, before);

    let later = now + PENDING_TTL.as_secs() as i64 + 1;
    groups.sweep(later).await.unwrap();
    // Bob's stays.
    assert_eq!(rows_of_group(&env, "Membership", &g).await, 1);
    let (s, b) = join_http(&env, &carol, &g, None).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["role"], "member", "{b}");
}

/// Channels made discoverable before the upgrade are in the discovery feed
/// after it (§11.2; docs/decisions/0034, "Finding the candidates"): the
/// feed's query reaches rows written before the deploy.
#[tokio::test]
async fn channels_written_before_the_upgrade_are_discovered() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut env = env_with(EnvOptions {
        schema: Some(fixtures.join("schema-81e8cb1.rhype")),
        ..Default::default()
    })
    .await;
    let olive = local(&env, "olive").await;
    let g = id(&create_group(&env, &olive, group_body("d", "discoverable")).await);
    let body = json!({"type": "text", "tier": "discoverable"});
    let c = id(&create_channel(&env, &olive, &g, body).await);

    env.server.upgrade();
    // A read reconnects after the restart.
    assert!(env.state.groups.store.group(&g).await.unwrap().is_some());
    let (s, page) = call(&env, None, "GET", "/api/discover", None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let want = format!("https://providera.com/api/groups/{g}/channels/{c}");
    assert_eq!(page["items"][0]["channel"], want, "{page}");
}
