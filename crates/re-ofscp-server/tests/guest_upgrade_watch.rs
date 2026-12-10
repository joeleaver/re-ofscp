//! The watch (docs/decisions/0032, *Writes that land late*): a write whose
//! round trip failed may be applied at any later time (it may wait for an
//! execution slot for as long as the database's slots are busy), and a
//! crash loses the notes of writes in flight. So every upgraded guest gets
//! a registry pass at growing intervals, for good, from its tombstone: a
//! row stored under its name however late is re-keyed by the next one, in
//! this process or another, before or after a restart.

mod common;

use axum::http::StatusCode;
use common::accounts::restarted;
use common::groups::{Env, Party, join};
use common::upgrade::{PASSWORD, account, handle_of, merge, say, setup, stage};
use re_ofscp_server::AppState;
use re_ofscp_server::db::Ql;
use re_ofscp_server::upgrade::tombstone::{self, WATCH_FIRST_SECS, WATCH_MAX_SECS, Watched};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades};
use serde_json::Value;

/// A read marker of `owner` in `scope`, written the way the read-marker
/// store writes one: declaring the actor it stores.
fn marker(owner: &str, scope: &str, now: i64) -> Ql {
    Ql::new("ReadMarker.create({ key: ")
        .str(&format!("{owner} {scope}"))
        .raw(", owner: ")
        .actor(owner)
        .raw(", scope_id: ")
        .str(scope)
        .raw(", message_id: \"msg_x\", n: 1, own: 0, updated_at: ")
        .unix_seconds(now)
        .raw(" })")
}

/// How many read markers `owner` holds.
async fn markers_of(env: &Env, owner: &str) -> usize {
    let q = Ql::new("ReadMarker.filter(.owner == ").str(owner).raw(")");
    env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

/// A write naming `owner` that lands with its note gone: its round trip
/// failed (noted then, and fenced already) and the database applied it
/// afterwards, or the process holding the note died.
async fn unnoted_write(env: &Env, owner: &str, scope: &str) {
    let now = env.state.verifier.now();
    env.state
        .db
        .execute(&marker(owner, scope, now))
        .await
        .unwrap();
    env.state.db.named().take(usize::MAX).handled();
    assert_eq!(markers_of(env, owner).await, 1);
}

/// `guest`'s watch schedule.
async fn watch_of(state: &AppState, guest: &str) -> Watched {
    tombstone::due(&state.db, i64::MAX / 2, 100)
        .await
        .unwrap()
        .into_iter()
        .find(|w| w.tombstone.guest == guest)
        .unwrap()
}

/// A guest merged into bob, its upgrade settled, and what earlier writes
/// noted fenced (which leaves a settling record, finished):
/// `(env, guest, bob)`.
async fn merged() -> (Env, Party, Party) {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    Upgrades::fence_pending(&env.state).await.unwrap();
    (env, guest, bob)
}

#[tokio::test]
async fn a_write_landing_after_every_pass_is_re_keyed_by_the_watch_however_late() {
    let (env, guest, bob) = merged().await;
    let g = handle_of(&guest);
    let first = watch_of(&env.state, g).await;
    assert_eq!(first.every, WATCH_FIRST_SECS);

    // Pass after pass, the interval doubles up to a week and stays there:
    // a write landing after any of them is re-keyed by the next.
    let mut w = first;
    let mut lands = 0;
    for round in 0..16 {
        unnoted_write(&env, &guest.actor, &format!("chn_{round}")).await;
        lands += 1;
        // Nothing before the pass is due.
        assert_eq!(Upgrades::watch_due(&env.state, w.due - 1).await.unwrap(), 0);
        assert_eq!(markers_of(&env, &guest.actor).await, 1);
        assert_eq!(Upgrades::watch_due(&env.state, w.due).await.unwrap(), 1);
        assert_eq!(markers_of(&env, &guest.actor).await, 0);
        assert_eq!(markers_of(&env, &bob.actor).await, lands);
        let next = watch_of(&env.state, g).await;
        assert_eq!(next.every, tombstone::next_interval(w.every));
        assert_eq!(next.due, w.due + next.every);
        w = next;
    }
    assert_eq!(w.every, WATCH_MAX_SECS);
}

#[tokio::test]
async fn the_watch_is_in_the_database_and_one_process_takes_each_pass() {
    let (env, guest, bob) = merged().await;
    let g = handle_of(&guest);
    let w = watch_of(&env.state, g).await;
    // The process holding the note dies; the write lands.
    unnoted_write(&env, &guest.actor, "chn_other").await;

    // Two processes, one restarted, both read the pass as due before
    // either takes it: exactly one claim wins.
    let next = restarted(&env).await;
    let mine = tombstone::due(&next.db, w.due, 10).await.unwrap();
    let theirs = tombstone::due(&env.state.db, w.due, 10).await.unwrap();
    assert_eq!((mine.len(), theirs.len()), (1, 1));
    assert!(tombstone::claim(&next.db, &mine[0], w.due).await.unwrap());
    assert!(
        !tombstone::claim(&env.state.db, &theirs[0], w.due)
            .await
            .unwrap()
    );
    // The winner dies before running it: the pass falls due again
    // WATCH_FIRST_SECS later, and the restarted process runs it then.
    let again = w.due + WATCH_FIRST_SECS;
    assert_eq!(Upgrades::watch_due(&next, again - 1).await.unwrap(), 0);
    assert_eq!(Upgrades::watch_due(&next, again).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 1);
}

#[tokio::test]
async fn the_fence_starts_the_watch_over() {
    let (env, guest, bob) = merged().await;
    let g = handle_of(&guest);
    let w = watch_of(&env.state, g).await;
    assert_eq!(Upgrades::watch_due(&env.state, w.due).await.unwrap(), 1);
    assert_eq!(watch_of(&env.state, g).await.every, 2 * WATCH_FIRST_SECS);

    // A write naming the guest is noted (its round trip may have failed,
    // and the write may still land later): the fence re-keys it and puts
    // the next watch pass close again.
    let now = env.state.verifier.now();
    env.state
        .db
        .execute(&marker(&guest.actor, "chn_fenced", now))
        .await
        .unwrap();
    assert_eq!(Upgrades::fence_pending(&env.state).await.unwrap(), 1);
    assert_eq!(markers_of(&env, &bob.actor).await, 1);
    let after = watch_of(&env.state, g).await;
    assert_eq!(after.every, WATCH_FIRST_SECS);
    assert_eq!(after.due, env.state.verifier.now() + WATCH_FIRST_SECS);
}

#[tokio::test]
async fn a_tombstone_from_before_the_watch_is_given_one() {
    let (env, _alice, _chan, _guest) = setup().await;
    let bob = account(&env, "bob").await;
    let now = env.state.verifier.now();
    // Written by a release without the watch.
    let old = Ql::new("UpgradedGuest.create({ guest: \"guest_old\", kind: \"merge\", target: \"bob\", finished_at: ")
        .unix_seconds(now)
        .raw(" })");
    env.state.db.execute(&old).await.unwrap();
    let old_guest = "guest_old@providera.com";
    unnoted_write(&env, old_guest, "chn_old").await;
    assert_eq!(Upgrades::watch_due(&env.state, now).await.unwrap(), 0);

    assert_eq!(Upgrades::watch_unwatched(&env.state, now).await.unwrap(), 1);
    assert_eq!(Upgrades::watch_unwatched(&env.state, now).await.unwrap(), 0);
    assert_eq!(Upgrades::watch_due(&env.state, now).await.unwrap(), 1);
    assert_eq!(markers_of(&env, old_guest).await, 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 1);
}

#[tokio::test]
async fn the_longest_due_passes_are_taken_first() {
    let (env, _alice, _chan, _guest) = setup().await;
    let now = env.state.verifier.now();
    // Written so that neither the order they were written in nor their
    // guests' order gives the longest-due.
    for (guest, late) in [
        ("guest_a", 10),
        ("guest_b", 30),
        ("guest_c", 20),
        ("guest_d", 40),
    ] {
        let q = Ql::new("UpgradedGuest.create({ guest: ")
            .str(guest)
            .raw(", kind: \"merge\", target: \"bob\", finished_at: ")
            .unix_seconds(now)
            .raw(", watch_due: ")
            .unix_seconds(now - late)
            .raw(", watch_every: ")
            .int(WATCH_FIRST_SECS)
            .raw(" })");
        env.state.db.execute(&q).await.unwrap();
    }
    let due = tombstone::due(&env.state.db, now, 2).await.unwrap();
    let guests: Vec<_> = due.iter().map(|w| w.tombstone.guest.as_str()).collect();
    assert_eq!(guests, ["guest_d", "guest_b"]);
}
