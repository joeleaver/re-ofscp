//! Writes that land under a guest's name after the fence's pass
//! (docs/decisions/0032, *Writes that land late*): a write whose round
//! trip failed is noted then but may be applied later, and a shutdown or
//! a crash loses the in-memory notes. The fence leaves the settling record
//! behind, so the sweeper's final pass, once the record is idle, re-keys
//! what landed after it, in this process or the next; and a shutdown
//! fences what the flushed queues noted. A write applied after all of
//! these is the watch's (tests/guest_upgrade_watch.rs).

mod common;

use axum::http::StatusCode;
use common::accounts::restarted;
use common::groups::{Env, Party, join};
use common::messages::Chan;
use common::upgrade::{PASSWORD, account, handle_of, merge, say, setup, stage};
use re_ofscp_server::db::Ql;
use re_ofscp_server::upgrade::record::{self, Created, Kind, Record, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades};
use serde_json::Value;

/// A read marker of `owner` in `scope` at message `m`, written the way the
/// read-marker store writes one: declaring the actor it stores.
fn marker(owner: &str, scope: &str, m: &str, now: i64) -> Ql {
    Ql::new("ReadMarker.create({ key: ")
        .str(&format!("{owner} {scope}"))
        .raw(", owner: ")
        .actor(owner)
        .raw(", scope_id: ")
        .str(scope)
        .raw(", message_id: ")
        .str(m)
        .raw(", n: 1, own: 0, updated_at: ")
        .unix_seconds(now)
        .raw(" })")
}

/// How many read markers `owner` holds.
async fn markers_of(env: &Env, owner: &str) -> usize {
    let q = Ql::new("ReadMarker.filter(.owner == ").str(owner).raw(")");
    env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

/// A guest merged into bob, its upgrade settled and its record gone, and
/// what earlier writes noted fenced: `(env, guest, bob, chan, message)`.
async fn merged() -> (Env, Party, Party, Chan, String) {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    Upgrades::fence_pending(&env.state).await.unwrap();
    (env, guest, bob, chan, g1)
}

/// A write naming the guest, noted, and fenced: the record is left
/// settling.
async fn fenced_write(env: &Env, guest: &Party, chan: &Chan, m: &str) {
    let now = env.state.verifier.now();
    env.state
        .db
        .execute(&marker(&guest.actor, &chan.c, m, now))
        .await
        .unwrap();
    assert_eq!(Upgrades::fence_pending(&env.state).await.unwrap(), 1);
    assert_eq!(markers_of(env, &guest.actor).await, 0);
    assert_eq!(stage(env, handle_of(guest)).await, Some(Stage::Settling));
}

/// A write naming the guest whose note is gone before the write lands:
/// its round trip failed (noted then, fenced already) and the server
/// applied it afterwards, or the process holding the note died.
async fn unnoted_write(env: &Env, guest: &Party, scope: &str, m: &str) {
    let now = env.state.verifier.now();
    env.state
        .db
        .execute(&marker(&guest.actor, scope, m, now))
        .await
        .unwrap();
    env.state.db.named().take(usize::MAX).handled();
    assert_eq!(markers_of(env, &guest.actor).await, 1);
}

#[tokio::test]
async fn a_write_applied_after_the_fences_pass_is_re_keyed_by_the_sweepers_final_pass() {
    let (env, guest, bob, chan, g1) = merged().await;
    fenced_write(&env, &guest, &chan, &g1).await;
    unnoted_write(&env, &guest, "chn_other", &g1).await;

    // Not before the record has been idle long enough for such a write.
    let now = env.state.verifier.now();
    assert_eq!(Upgrades::resume_stale(&env.state, now).await.unwrap(), 0);
    assert_eq!(markers_of(&env, &guest.actor).await, 1);

    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 2);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
}

#[tokio::test]
async fn a_fence_after_the_final_pass_began_keeps_the_record_for_another() {
    let (env, guest, _bob, chan, g1) = merged().await;
    fenced_write(&env, &guest, &chan, &g1).await;
    // Another write lands and is fenced: the record is owed a pass again,
    // so a final pass that read it before keeps it (its revision moved).
    let rec_before = record::freshness(&env.state.db, handle_of(&guest))
        .await
        .unwrap()
        .unwrap();
    fenced_write(&env, &guest, &chan, &g1).await;
    let rec_after = record::freshness(&env.state.db, handle_of(&guest))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(rec_before.rev, rec_after.rev);
    record::delete_settled(&env.state.db, handle_of(&guest), &rec_before.rev)
        .await
        .unwrap();
    assert_eq!(stage(&env, handle_of(&guest)).await, Some(Stage::Settling));
}

/// The settling record a fence makes for `guest`, merged into bob, once
/// its record is gone (`fence.rs`).
fn rebuilt(guest: &str) -> Record {
    Record {
        guest: guest.to_owned(),
        kind: Kind::Merge,
        target: "bob".to_owned(),
        stage: Stage::Settling,
        password_hash: String::new(),
        display_name: None,
        invite_hash: None,
    }
}

#[tokio::test]
async fn a_final_pass_that_read_a_deleted_record_keeps_the_one_a_fence_made_since() {
    let (env, guest, _bob, _chan, _g1) = merged().await;
    let db = &env.state.db;
    let g = handle_of(&guest);
    let now = env.state.verifier.now();
    // Its settling records all gone (merging fenced the guest's message).
    record::delete(db, g).await.unwrap();
    // A fence makes a settling record; one sweeper's final pass reads it,
    // and another's deletes it meanwhile.
    assert!(matches!(
        record::create(db, &rebuilt(g), now).await.unwrap(),
        Created::New
    ));
    let stale = record::freshness(db, g).await.unwrap().unwrap();
    record::delete_settled(db, g, &stale.rev).await.unwrap();
    assert_eq!(stage(&env, g).await, None);
    // A later write is fenced: a new record, under a revision of its own.
    assert!(matches!(
        record::create(db, &rebuilt(g), now).await.unwrap(),
        Created::New
    ));
    let made = record::freshness(db, g).await.unwrap().unwrap();
    assert_ne!(made.rev, stale.rev);
    // The first pass's delete, on the revision it read, keeps it.
    record::delete_settled(db, g, &stale.rev).await.unwrap();
    assert_eq!(stage(&env, g).await, Some(Stage::Settling));
}

#[tokio::test]
async fn the_shutdown_fences_what_the_flushed_queues_noted() {
    let (env, guest, bob, chan, g1) = merged().await;
    // A queued job, flushed at shutdown, writes a row naming the guest.
    let now = env.state.verifier.now();
    env.state
        .db
        .execute(&marker(&guest.actor, &chan.c, &g1, now))
        .await
        .unwrap();
    Upgrades::fence_at_shutdown(&env.state).await;
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 1);
}

#[tokio::test]
async fn the_next_process_re_keys_what_landed_after_a_crash() {
    let (env, guest, bob, chan, g1) = merged().await;
    fenced_write(&env, &guest, &chan, &g1).await;
    // The process dies holding the note of a write that then lands.
    unnoted_write(&env, &guest, "chn_other", &g1).await;

    let next = restarted(&env).await;
    let later = next.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&next, later).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 2);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
}
