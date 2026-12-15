//! Moving from the fence (docs/decisions/0040): an upgrade record an older
//! release left in its `settling` stage, with rows that release let
//! commit under the guest's name, is given one registry pass once idle,
//! in this process or the next, and deleted. This release never leaves a
//! record behind: an upgrade's record goes when it finishes, and a write
//! naming the guest afterwards is refused, not chased.

mod common;

use axum::http::StatusCode;
use common::accounts::restarted;
use common::groups::{Env, Party, join};
use common::messages::Chan;
use common::upgrade::{
    PASSWORD, account, account_invite, claim, handle_of, marker, markers_of, merge, merge_record,
    say, setup, stage, unguarded,
};
use re_ofscp_server::db::DbError;
use re_ofscp_server::upgrade::record::{self, Created, Kind, Record, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades};
use serde_json::json;

/// A guest merged into bob, its upgrade finished and its record gone:
/// `(env, guest, bob, chan, message)`.
async fn merged() -> (Env, Party, Party, Chan, String) {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    (env, guest, bob, chan, g1)
}

/// What an older release could leave of `rec`'s upgrade: its record
/// settling, and a row it let commit under the guest's name in `scope`.
async fn left_settling(env: &Env, rec: &Record, owner: &str, scope: &str, m: &str) {
    let now = env.state.verifier.now();
    assert!(matches!(
        record::create(&env.state.db, rec, now).await.unwrap(),
        Created::New
    ));
    unguarded(env, &marker(owner, scope, m, now)).await;
    assert_eq!(markers_of(env, owner).await, 1);
}

#[tokio::test]
async fn a_record_left_settling_gets_one_pass_once_idle_and_is_deleted() {
    let (env, guest, bob, chan, g1) = merged().await;
    let g = handle_of(&guest);
    let rec = merge_record(g, "bob", Stage::Settling);
    left_settling(&env, &rec, &guest.actor, &chan.c, &g1).await;

    // Not before the record has been idle as long as any upgrade waits.
    let now = env.state.verifier.now();
    assert_eq!(Upgrades::resume_stale(&env.state, now).await.unwrap(), 0);
    assert_eq!(markers_of(&env, &guest.actor).await, 1);

    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 1);
    assert_eq!(stage(&env, g).await, None);
    // One pass: nothing is left for another.
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 0);
}

#[tokio::test]
async fn a_claims_record_left_settling_moves_its_rows_to_the_claimed_account() {
    let (env, _alice, chan, guest) = setup().await;
    let g = handle_of(&guest);
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, p) = claim(&env, &guest, body).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(stage(&env, g).await, None);
    let rec = Record {
        kind: Kind::Claim,
        target: "ada".to_owned(),
        ..merge_record(g, "ada", Stage::Settling)
    };
    left_settling(&env, &rec, &guest.actor, &chan.c, &g1).await;

    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, "ada@providera.com").await, 1);
    assert_eq!(stage(&env, g).await, None);
}

#[tokio::test]
async fn a_finished_upgrade_leaves_no_record_and_a_late_write_makes_none() {
    let (env, guest, _bob, chan, g1) = merged().await;
    let g = handle_of(&guest);
    // A write naming the guest after the upgrade finished is refused, and
    // nothing makes a record for it, as the fence once did.
    let late = marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    assert!(matches!(
        env.state.db.execute(&late).await,
        Err(DbError::GuestUpgraded { .. })
    ));
    assert_eq!(stage(&env, g).await, None);
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 0);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
}

#[tokio::test]
async fn a_job_flushed_at_shutdown_naming_an_upgraded_guest_is_refused() {
    let (env, guest, bob, chan, g1) = merged().await;
    // A queued job, flushed at shutdown, writes a row naming the guest:
    // refused when it commits, so the shutdown owes the guest nothing.
    let now = env.state.verifier.now();
    let job = marker(&guest.actor, &chan.c, &g1, now);
    assert!(
        env.state
            .db
            .execute(&job)
            .await
            .unwrap_err()
            .is_guest_refusal()
    );
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 0);
}

#[tokio::test]
async fn the_next_process_finishes_a_record_left_settling() {
    let (env, guest, bob, chan, g1) = merged().await;
    let g = handle_of(&guest);
    let rec = merge_record(g, "bob", Stage::Settling);
    left_settling(&env, &rec, &guest.actor, &chan.c, &g1).await;
    // A second row that release let commit before it stopped.
    unguarded(
        &env,
        &marker(&guest.actor, "chn_other", &g1, env.state.verifier.now()),
    )
    .await;

    let next = restarted(&env).await;
    let later = next.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&next, later).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 2);
    assert_eq!(stage(&env, g).await, None);
}
