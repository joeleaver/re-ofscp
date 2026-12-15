//! The re-keying lease (docs/decisions/0040, *Re-keying is serialized*):
//! a run that died re-keying keeps it until its upgrade is resumed, which
//! takes it again; and a lease whose holder is not re-keying is free.

mod common;

use axum::http::StatusCode;
use common::groups::Env;
use common::upgrade::{
    PASSWORD, account, guest_of, handle_of, lease_holder, merge, merge_record, set_lease_holder,
    setup, stage,
};
use re_ofscp_server::accounts::store::status;
use re_ofscp_server::db::Ql;
use re_ofscp_server::upgrade::record::{self, Created, Stage};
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
