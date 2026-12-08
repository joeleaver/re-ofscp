//! Writes that land under a guest's name after its upgrade
//! (docs/decisions/0032, *Writes that land late*): the fence re-keys
//! them, and nothing an upgrade does waits for a queue to drain or a
//! connection to close, nor is a crashed upgrade held back by finished
//! ones.

mod common;

use axum::http::StatusCode;
use common::groups::join;
use common::read_markers::{connect, scopes};
use common::upgrade::{PASSWORD, account, handle_of, merge, say, setup, stage};
use re_ofscp_server::accounts::Disabled;
use re_ofscp_server::db::Ql;
use re_ofscp_server::notifications::background::Job;
use re_ofscp_server::upgrade::record::{self, Kind, Record, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades, tombstone};
use serde_json::{Value, json};

fn merge_record(guest: &str, target: &str, stage: Stage) -> Record {
    Record {
        guest: guest.to_owned(),
        kind: Kind::Merge,
        target: target.to_owned(),
        stage,
        password_hash: String::new(),
        display_name: None,
        invite_hash: None,
    }
}

/// How many rows `q` finds.
async fn count(env: &common::groups::Env, q: Ql) -> usize {
    env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

#[tokio::test]
async fn an_upgrade_settles_while_the_notification_queue_is_kept_busy() {
    let (env, _alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let queue = env.state.notifications.background();
    // Work stays queued for as long as the test runs.
    let _hold = queue.hold();
    queue
        .enqueue(Job {
            channel_id: chan.c.clone(),
            group_id: chan.g.clone(),
            message_id: "msg_never_handled".to_owned(),
        })
        .await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    let settling = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Upgrades::resume_stale(&env.state, later),
    )
    .await
    .expect("settling does not wait for the queue");
    assert_eq!(settling.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    assert_eq!(queue.unfinished(), 1, "the queue was busy throughout");
}

#[tokio::test]
async fn a_crashed_rekeying_upgrade_is_resumed_however_many_are_settling() {
    let (env, _alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let g1 = say(&env, &guest, &chan, "before the crash", None).await;
    let now = env.state.verifier.now();
    // More settling records than a sweep takes, older than the crashed
    // upgrade's.
    for i in 0..30 {
        let rec = merge_record(&format!("guest_settling{i}"), "bob", Stage::Settling);
        record::create(&env.state.db, &rec, now).await.unwrap();
    }
    let g = handle_of(&guest);
    env.state.accounts.store.freeze_guest(g).await.unwrap();
    record::create(&env.state.db, &merge_record(g, "bob", Stage::Rekeying), now)
        .await
        .unwrap();

    let later = now + RESUME_AFTER_SECS + 1;
    Upgrades::resume_stale(&env.state, later).await.unwrap();
    // One sweep finished it: the guest is gone, its message bob's.
    assert_eq!(stage(&env, g).await, Some(Stage::Settling));
    assert!(
        env.state
            .accounts
            .store
            .find_user(g)
            .await
            .unwrap()
            .is_none()
    );
    let mine = Ql::new("Message.filter(.message_id == ")
        .str(&g1)
        .raw(" && .author == \"bob@providera.com\")");
    assert_eq!(count(&env, mine).await, 1);
}

#[tokio::test]
async fn a_guest_connection_open_across_the_merge_is_closed_and_holds_nothing_up() {
    let (env, _alice, _chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let mut live = connect(&env, &guest).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    // Settled at once, whether or not the connection has gone yet.
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    let (code, _) = live.closed().await;
    assert_eq!(code, 4003);
}

#[tokio::test]
async fn a_guest_handshake_verifying_across_the_merge_checks_its_key_again() {
    let (env, _alice, _chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    // A handshake reads the access epoch before it verifies, and checks
    // its key again once registered if the epoch moved meanwhile; so one
    // that verified before the freeze and registers after the merge closed
    // the guest's connections is closed then.
    let before = env.state.ws.access_epoch();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert!(env.state.ws.access_epoch() > before);
    // And that check finds no key for the guest any more.
    let mut late =
        common::ws::Client::connect(common::ws::serve(env.app.clone()).await, "10.0.0.2").await;
    let at = common::harness::SIGNED_AT.unix_timestamp();
    late.answer_challenge("providera.com", &guest.actor, &guest.key_id, &guest.key, at)
        .await;
    let (code, _) = late.closed().await;
    assert_eq!(code, 4001);
}

/// A read marker of `owner` in `scope` at message `m`, written the way the
/// read-marker store writes one: declaring the actor it stores.
fn late_marker(owner: &str, scope: &str, m: &str, now: i64) -> Ql {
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

#[tokio::test]
async fn a_write_naming_the_guest_after_its_upgrade_settled_is_re_keyed_by_the_fence() {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    // What remains of the guest: its tombstone.
    let t = tombstone::find(&env.state.db, handle_of(&guest))
        .await
        .unwrap()
        .expect("a tombstone");
    assert_eq!((t.kind, t.target.as_str()), (Kind::Merge, "bob"));
    // Discard what earlier writes noted: only the late one counts here.
    Upgrades::fence_pending(&env.state).await.unwrap();

    // A request verified as the guest long before writes its marker now.
    let late = late_marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    env.state.db.execute(&late).await.unwrap();
    assert_eq!(Upgrades::fence_pending(&env.state).await.unwrap(), 1);

    let left = Ql::new("ReadMarker.filter(.owner == ")
        .str(&guest.actor)
        .raw(")");
    assert_eq!(count(&env, left).await, 0);
    let got = scopes(&env, &bob).await;
    let entry = got.iter().find(|s| s["scopeId"] == chan.c).unwrap();
    assert_eq!(entry["lastReadMessageId"], json!(g1), "{got:?}");
    // The fence's pass settled again: no record is left behind.
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
}

#[tokio::test]
async fn the_fence_leaves_a_guest_that_was_never_upgraded_alone() {
    let (env, _alice, chan, guest) = setup().await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    Upgrades::fence_pending(&env.state).await.unwrap();
    let mark = late_marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    env.state.db.execute(&mark).await.unwrap();
    assert_eq!(Upgrades::fence_pending(&env.state).await.unwrap(), 0);
    let mine = Ql::new("ReadMarker.filter(.owner == ")
        .str(&guest.actor)
        .raw(")");
    assert_eq!(count(&env, mine).await, 1);
}

#[tokio::test]
async fn a_disable_of_a_guest_merged_meanwhile_finds_it_gone() {
    let (env, _alice, _chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let accounts = &env.state.accounts;
    // An admin's disable, read before the merge, lands after it.
    let user = accounts
        .store
        .find_user(handle_of(&guest))
        .await
        .unwrap()
        .unwrap();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(
        accounts.disable_account(&user, 0).await.unwrap(),
        Disabled::Gone
    );
}
