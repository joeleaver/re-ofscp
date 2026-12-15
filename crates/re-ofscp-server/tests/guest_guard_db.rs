//! The guest guard against the real database (docs/decisions/0040): what
//! rhypedb answers when a guard rejects, a guarded write refused once its
//! guest is being re-keyed, a write's own filter failing after its guard,
//! and concurrent guarded writes for one guest.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::gated::Gated;
use common::groups::Env;
use common::upgrade::{handle_of, setup};
use re_ofscp_server::accounts::store::status;
use re_ofscp_server::db::guest_guard::rejected_at;
use re_ofscp_server::db::{Db, DbError, Ql};
use serde_json::Value;

/// A read marker of `owner` with key `key`, declaring the actor it stores.
fn marker(key: &str, owner: &str, n: i64) -> Ql {
    Ql::new("ReadMarker.create({ key: ")
        .str(key)
        .raw(", owner: ")
        .actor(owner)
        .raw(", scope_id: \"chn_test\", message_id: \"msg_test\", n: ")
        .int(n)
        .raw(", own: 0, updated_at: ")
        .unix_seconds(1_700_000_000)
        .raw(" })")
}

/// The read markers with key `key`, as stored.
async fn markers(db: &Db, key: &str) -> Vec<Value> {
    let q = Ql::new("ReadMarker.filter(.key == ").str(key).raw(")");
    db.fetch::<Value>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.data)
        .collect()
}

/// The id of `handle`'s `User` row.
async fn user_id(env: &Env, handle: &str) -> u64 {
    let q = Ql::new("User.filter(.handle == ").str(handle).raw(")");
    env.state.db.fetch::<Value>(&q).await.unwrap()[0].id
}

/// Move `handle`'s status to `to`, as the upgrade's stage 4 does.
async fn set_status(env: &Env, handle: &str, to: &'static str) {
    let q = Ql::new("User.filter(.handle == ")
        .str(handle)
        .raw(").update({ status: ")
        .str(to)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn a_rejected_guard_names_its_statement() {
    let (env, _alice, _chan, guest) = setup().await;
    let id = user_id(&env, handle_of(&guest)).await;
    // A guest row never matches `.guest == false`: the first statement's
    // guard rejects, and nothing of the transaction is applied.
    let q = Ql::new("transaction { User.get(")
        .uint(id)
        .raw(").filter(.guest == false).update({ guest: true }); ")
        .raw("ReadMarker.create({ key: \"k\", owner: \"x\", scope_id: \"s\", ")
        .raw("message_id: \"m\", n: 1, own: 0, updated_at: 0 }); }");
    let e = env.state.db.execute(&q).await.unwrap_err();
    assert_eq!(rejected_at(&e), Some(0), "{e:?}");
    assert!(markers(&env.state.db, "k").await.is_empty());
}

#[tokio::test]
async fn a_guarded_create_is_refused_once_its_guest_is_being_re_keyed() {
    let (env, _alice, _chan, guest) = setup().await;
    let db = &env.state.db;
    // Before: guarded, and written.
    db.execute(&marker("before", &guest.actor, 1))
        .await
        .unwrap();
    assert_eq!(markers(db, "before").await.len(), 1);
    // Once `rekeying`, refused, and nothing is stored.
    set_status(&env, handle_of(&guest), status::REKEYING).await;
    let e = db.execute(&marker("after", &guest.actor, 1)).await;
    assert_eq!(
        e,
        Err(DbError::GuestUpgrading(handle_of(&guest).to_owned()))
    );
    assert!(markers(db, "after").await.is_empty());
    // `upgrading` alone (frozen, not yet re-keying) does not refuse.
    set_status(&env, handle_of(&guest), status::UPGRADING).await;
    db.execute(&marker("frozen", &guest.actor, 1))
        .await
        .unwrap();
    assert_eq!(markers(db, "frozen").await.len(), 1);
}

#[tokio::test]
async fn a_write_whose_own_filter_fails_after_the_guard_is_skipped() {
    let (env, _alice, _chan, guest) = setup().await;
    env.state
        .db
        .execute(&marker("k1", "alice@providera.com", 1))
        .await
        .unwrap();
    let mut gated = Gated::new(&env, "transaction {").await;
    // An update of the one marker at `n == 1` that stores the guest.
    let update = Ql::update_one(
        "ReadMarker",
        Ql::new(".key == \"k1\" && .n == 1"),
        Ql::new("owner: ").actor(&guest.actor).raw(", n: 2"),
    );
    let db = gated.db.clone();
    let write = tokio::spawn(async move { db.write_one_object(&update).await });
    // Its id was read and its transaction sent: move the marker on first.
    let held = gated.held().await;
    let moved = Ql::new("ReadMarker.filter(.key == \"k1\").update({ n: 5 })");
    env.state.db.execute(&moved).await.unwrap();
    drop(held);
    let result = write.await.unwrap().unwrap();
    assert!(
        result.into_objects().is_empty(),
        "skipped, as the lone update"
    );
    let row = &markers(&env.state.db, "k1").await[0];
    assert_eq!(row["owner"], "alice@providera.com");
    assert_eq!(row["n"], 5);
}

#[tokio::test]
async fn concurrent_guarded_writes_for_one_guest_all_land() {
    const N: usize = 16;
    let (env, _alice, _chan, guest) = setup().await;
    let db: Arc<Db> = env.state.db.clone();
    let writes: Vec<_> = (0..N)
        .map(|i| {
            let (db, actor) = (db.clone(), guest.actor.clone());
            tokio::spawn(async move { db.execute(&marker(&format!("c{i}"), &actor, 1)).await })
        })
        .collect();
    for w in writes {
        tokio::time::timeout(Duration::from_secs(30), w)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    let q = Ql::new("ReadMarker.filter(.owner == ")
        .str(&guest.actor)
        .raw(")");
    assert_eq!(db.fetch::<Value>(&q).await.unwrap().len(), N);
}
