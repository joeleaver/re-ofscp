//! The re-keying lease (docs/decisions/0040, *Re-keying is serialized*):
//! a run that died re-keying or finishing keeps it until its upgrade is
//! resumed; a pass that fails gives it back; and a lease whose holder is
//! not re-keying is free.

mod common;

use axum::http::StatusCode;
use common::groups::Env;
use common::upgrade::{
    PASSWORD, account, guest_of, handle_of, lease_holder, merge, merge_record, set_lease_holder,
    setup, stage,
};
use re_ofscp_server::accounts::store::status;
use re_ofscp_server::db::Ql;
use re_ofscp_server::upgrade::record::{self, Created, Kind, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades, tombstone};
use serde_json::Value;

async fn set_status(env: &Env, guest: &str, to: &str) {
    let q = Ql::new("User.filter(.handle == ")
        .str(guest)
        .raw(").update({ status: ")
        .str(to)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

async fn status_of(env: &Env, guest: &str) -> String {
    let q = Ql::new("User.filter(.handle == ").str(guest).raw(")");
    let rows = env.state.db.fetch::<Value>(&q).await.unwrap();
    rows[0].data["status"].as_str().unwrap().to_owned()
}

async fn target_of(env: &Env, guest: &str) -> String {
    tombstone::find(&env.state.db, guest)
        .await
        .unwrap()
        .unwrap()
        .target
}

#[tokio::test]
async fn a_lease_left_by_a_run_that_died_is_taken_again_when_it_resumes() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let _bob = account(&env, "bob").await;
    let _carol = account(&env, "carol").await;
    // `two`'s upgrade died re-keying: its record, its status and the
    // lease are as that run left them.
    let now = env.state.verifier.now();
    let rec = merge_record(handle_of(&two), "carol", Stage::Rekeying);
    let created = record::create(&env.state.db, &rec, now).await.unwrap();
    assert!(matches!(created, Created::New), "{created:?}");
    set_status(&env, handle_of(&two), status::REKEYING).await;
    set_lease_holder(&env, handle_of(&two)).await;
    // No other guest is re-keyed meanwhile: `one` stays frozen.
    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{p}");
    assert_eq!(status_of(&env, handle_of(&one)).await, status::UPGRADING);
    assert_eq!(lease_holder(&env).await.as_deref(), Some(handle_of(&two)));
    // The sweeper resumes both: `two` takes its lease again and finishes,
    // then `one` takes it.
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    for _ in 0..3 {
        if stage(&env, handle_of(&one)).await.is_none()
            && stage(&env, handle_of(&two)).await.is_none()
        {
            break;
        }
        Upgrades::resume_stale(&env.state, later).await.unwrap();
    }
    assert_eq!(stage(&env, handle_of(&one)).await, None);
    assert_eq!(stage(&env, handle_of(&two)).await, None);
    assert_eq!(target_of(&env, handle_of(&one)).await, "bob");
    assert_eq!(target_of(&env, handle_of(&two)).await, "carol");
    assert_eq!(lease_holder(&env).await, Some(String::new()));
}

#[tokio::test]
async fn a_lease_whose_holder_is_not_re_keying_is_free() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let _bob = account(&env, "bob").await;
    // A holder that is a guest no longer re-keying (active again).
    set_lease_holder(&env, handle_of(&two)).await;
    assert_eq!(status_of(&env, handle_of(&two)).await, status::ACTIVE);
    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(lease_holder(&env).await, Some(String::new()));
    // A holder with neither row nor upgrade record (finished).
    let (_chan3, three) = guest_of(&env, &alice).await;
    let _carol = account(&env, "carol").await;
    set_lease_holder(&env, "guest_finished_long_ago").await;
    let (s, p) = merge(&env, &three, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(lease_holder(&env).await, Some(String::new()));
}

#[tokio::test]
async fn a_lease_whose_holder_has_a_record_but_no_row_is_held() {
    let (env, _alice, _chan, one) = setup().await;
    let _bob = account(&env, "bob").await;
    // An older release's settling record, whose guest is gone: its last
    // pass holds the lease while it runs.
    let now = env.state.verifier.now();
    let rec = merge_record("guest_settling", "bob", Stage::Settling);
    record::create(&env.state.db, &rec, now).await.unwrap();
    set_lease_holder(&env, "guest_settling").await;
    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{p}");
    assert_eq!(status_of(&env, handle_of(&one)).await, status::UPGRADING);
}

/// Leave `guest` as an upgrade into `target` that finished leaves it,
/// without its pass: its tombstone written and its row deleted. Rows that
/// name it are left behind, as a pass that never ran leaves them.
async fn finished_without_a_pass(env: &Env, guest: &str, target: &str) {
    let now = env.state.verifier.now();
    tombstone::create(&env.state.db, guest, Kind::Merge, target, now)
        .await
        .unwrap();
    let q = Ql::new("User.filter(.handle == ")
        .str(guest)
        .raw(" && .guest == true).delete()");
    env.state.db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn a_pass_that_fails_steps_back_and_gives_the_lease_back() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let _bob = account(&env, "bob").await;
    let _carol = account(&env, "carol").await;
    // `one` blocks `two`, and `two` is gone (upgraded into carol) with the
    // block still naming it: `one`'s pass is refused moving that block.
    common::dms::block_of(&env, &one, &two).await;
    finished_without_a_pass(&env, handle_of(&two), "carol").await;
    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{p}");
    // The guest is frozen again, not re-keying, and the lease is free.
    assert_eq!(status_of(&env, handle_of(&one)).await, status::UPGRADING);
    assert_eq!(stage(&env, handle_of(&one)).await, Some(Stage::Rekeying));
    assert_eq!(lease_holder(&env).await, Some(String::new()));
    // So another guest's upgrade takes it at once.
    let (_chan3, three) = guest_of(&env, &alice).await;
    let _dave = account(&env, "dave").await;
    let (s, p) = merge(&env, &three, "dave", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(target_of(&env, handle_of(&three)).await, "dave");
    assert_eq!(lease_holder(&env).await, Some(String::new()));
}

#[tokio::test]
async fn a_run_that_died_finishing_holds_the_lease_until_it_is_resumed() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let _bob = account(&env, "bob").await;
    let _carol = account(&env, "carol").await;
    // `two`'s upgrade died finishing: its pass ran and its row is deleted,
    // but its record is still there, and so is its hold on the lease.
    let now = env.state.verifier.now();
    let rec = merge_record(handle_of(&two), "carol", Stage::Finishing);
    let created = record::create(&env.state.db, &rec, now).await.unwrap();
    assert!(matches!(created, Created::New), "{created:?}");
    set_lease_holder(&env, handle_of(&two)).await;
    finished_without_a_pass(&env, handle_of(&two), "carol").await;
    // No other guest is re-keyed meanwhile.
    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{p}");
    assert_eq!(status_of(&env, handle_of(&one)).await, status::UPGRADING);
    assert_eq!(lease_holder(&env).await.as_deref(), Some(handle_of(&two)));
    // The sweeper finishes `two`, which frees the lease, and `one` then
    // takes it and finishes.
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    for _ in 0..3 {
        if stage(&env, handle_of(&one)).await.is_none()
            && stage(&env, handle_of(&two)).await.is_none()
        {
            break;
        }
        Upgrades::resume_stale(&env.state, later).await.unwrap();
    }
    assert_eq!(stage(&env, handle_of(&two)).await, None);
    assert_eq!(stage(&env, handle_of(&one)).await, None);
    assert_eq!(target_of(&env, handle_of(&one)).await, "bob");
    assert_eq!(lease_holder(&env).await, Some(String::new()));
}
