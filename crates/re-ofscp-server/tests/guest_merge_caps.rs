//! A guest merge (§4.8.1; docs/decisions/0032, *Caps*) into an account
//! near its limits, on a real rhypedb-server: every block is carried over
//! even past `MAX_BLOCKS`, listing still returns them all, and only new
//! blocks are refused until the account is under the limit again; the
//! guest's uploads and the bytes they charge move likewise.

mod common;

use std::collections::BTreeSet;

use axum::http::StatusCode;
use common::contacts::{actor, block, blocks, unblock};
use common::groups::Env;
use common::harness::SIGNED_AT;
use common::upgrade::{PASSWORD, account, merge, setup};
use futures_util::stream::{self, StreamExt as _};
use re_ofscp_server::blocks::MAX_BLOCKS;
use re_ofscp_server::blocks::count::BlockCounts;
use re_ofscp_server::blocks::store::BlockStore;
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::rows::{MediaRows, NewUpload};
use re_ofscp_types::Actor;
use serde_json::Value;

/// `owner` blocks `user{from}` to `user{to - 1}` of `domain`, straight in
/// the store.
async fn seed_blocks(env: &Env, owner: &Actor, domain: &str, from: usize, to: usize) {
    let store = BlockStore::new(env.state.db.clone());
    let store = &store;
    let now = SIGNED_AT.unix_timestamp();
    stream::iter(from..to)
        .for_each_concurrent(32, |i| async move {
            let blocked = actor(&format!("user{i}@{domain}"));
            store.create(owner, &blocked, now).await.unwrap();
        })
        .await;
}

#[tokio::test]
async fn a_merge_past_the_block_limit_keeps_every_block() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let (g, t) = (actor(&guest.actor), actor(&bob.actor));
    // bob is two short of the limit; the guest blocks five others.
    seed_blocks(&env, &t, "b.example", 0, MAX_BLOCKS - 2).await;
    seed_blocks(&env, &g, "c.example", 0, 5).await;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // Every block of both, none twice: three past the limit, and the
    // count (made from bob's rows, then raised by the guest's) says so;
    // the guest's count is gone (docs/decisions/0038).
    let counts = BlockCounts::new(env.state.db.clone(), BlockStore::new(env.state.db.clone()));
    let count = counts.get(&t).await.unwrap().map(|c| c.count);
    assert_eq!(count, Some(MAX_BLOCKS as i64 + 3));
    assert_eq!(counts.get(&g).await.unwrap(), None);
    let listed = blocks(&env, &bob).await;
    assert_eq!(listed.len(), MAX_BLOCKS + 3);
    let distinct: BTreeSet<&String> = listed.iter().collect();
    assert_eq!(distinct.len(), listed.len());
    for i in 0..5 {
        assert!(distinct.contains(&format!("user{i}@c.example")));
    }

    // Over the limit, a new block is refused; an existing one still holds.
    let (s, b) = block(&env, &bob, "new@d.example").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b) = block(&env, &bob, "user0@c.example").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // Four unblocks take bob under it: blocking works again.
    for i in 0..4 {
        let user = format!("user{i}@c.example");
        assert_eq!(unblock(&env, &bob, &user).await, StatusCode::NO_CONTENT);
    }
    assert_eq!(blocks(&env, &bob).await.len(), MAX_BLOCKS - 1);
    let (s, b) = block(&env, &bob, "new@d.example").await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b) = block(&env, &bob, "newer@d.example").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let count = counts.get(&t).await.unwrap().map(|c| c.count);
    assert_eq!(count, Some(MAX_BLOCKS as i64));
}

#[tokio::test]
async fn a_merge_moves_the_guests_uploads_and_their_bytes() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let rows = MediaRows::new(env.state.db.clone());
    let now = SIGNED_AT.unix_timestamp();
    // bob near a small quota; the guest with one upload of its own. Usage
    // is recounted from the `Upload` rows an account owns (decision 0029),
    // so each charge has its row.
    rows.create_upload(&NewUpload {
        upload_id: "upl_bob",
        uploader: &bob.actor,
        target: "providera.com",
        local: true,
        doc: "{}",
        bytes: 900,
        sweep_at: 0,
        created_at: now,
    })
    .await
    .unwrap();
    rows.charge(&bob.actor, 900, 1_000).await.unwrap();
    rows.charge(&guest.actor, 300, 1_000).await.unwrap();
    rows.create_upload(&NewUpload {
        upload_id: "upl_guest",
        uploader: &guest.actor,
        target: "providera.com",
        local: true,
        doc: "{}",
        bytes: 300,
        sweep_at: 0,
        created_at: now,
    })
    .await
    .unwrap();

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let q = Ql::new("Upload.filter(.upload_id == \"upl_guest\")");
    let found = env.state.db.fetch::<Value>(&q).await.unwrap();
    assert_eq!(found[0].data["uploader"], bob.actor.as_str());
    // Past bob's quota, which then refuses more.
    assert_eq!(rows.usage(&bob.actor).await.unwrap(), Some(1_200));
    assert_eq!(rows.usage(&guest.actor).await.unwrap(), None);
}
