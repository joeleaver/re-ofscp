//! What replaced the watch (docs/decisions/0040): a write whose round trip
//! failed may be applied at any later time (it may wait for an execution
//! slot for as long as the database's slots are busy), so nothing chases
//! it any more. Its guard judges it when it commits, against the guest's
//! row and tombstone in the database: however late it lands, in this
//! process or another, before or after a restart, a write naming an
//! upgraded guest is refused. The tombstone's retired watch schedule
//! (`watch_due`, `watch_every`) is neither written nor needed.
//!
//! The one write this cannot refuse, an older release's unguarded write
//! landing after re-keying, is pinned here as the documented residual
//! (decision 0040, *Moving from the fence*).

mod common;

use axum::http::StatusCode;
use common::accounts::restarted;
use common::groups::{Env, Party, join};
use common::upgrade::{
    PASSWORD, account, handle_of, marker, markers_of, merge, say, setup, stage, unguarded,
};
use re_ofscp_server::db::{Db, DbError, Ql};
use re_ofscp_server::upgrade::record::Kind;
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades, tombstone};
use serde_json::Value;

/// A guest merged into bob, its upgrade finished and its record gone:
/// `(env, guest, bob)`.
async fn merged() -> (Env, Party, Party) {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    (env, guest, bob)
}

/// The refusal of a write naming `guest`, upgraded into `target`.
fn upgraded(guest: &str, target: &str) -> Result<(), DbError> {
    Err(DbError::GuestUpgraded {
        guest: guest.to_owned(),
        target: target.to_owned(),
    })
}

/// Write a marker of `owner` in `scope` through `db`, as this release does.
async fn write(db: &Db, owner: &str, scope: &str, now: i64) -> Result<(), DbError> {
    db.execute(&marker(owner, scope, "msg_x", now)).await
}

#[tokio::test]
async fn a_write_naming_an_upgraded_guest_is_refused_however_late_it_lands() {
    let (env, guest, bob) = merged().await;
    let g = handle_of(&guest);
    let now = env.state.verifier.now();
    // At any time after the upgrade, up to and past the watch's old
    // ceiling of a week between passes, the write is refused when it
    // commits, and nothing lands under the guest's name.
    for (round, late) in [0, RESUME_AFTER_SECS, 7 * 24 * 60 * 60, 365 * 24 * 60 * 60]
        .into_iter()
        .enumerate()
    {
        let scope = format!("chn_{round}");
        let refused = write(&env.state.db, &guest.actor, &scope, now + late).await;
        assert_eq!(refused, upgraded(g, "bob"), "{late}");
        assert_eq!(markers_of(&env, &guest.actor).await, 0);
    }
    // Nothing was left for a sweep to move.
    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 0);
    assert_eq!(markers_of(&env, &bob.actor).await, 0);
}

#[tokio::test]
async fn a_restarted_process_refuses_a_write_naming_an_upgraded_guest() {
    let (env, guest, _bob) = merged().await;
    // The guard reads the guest's row and tombstone from the database, so
    // a process that never saw the upgrade (no cached id) refuses as the
    // first one does.
    let next = restarted(&env).await;
    let now = next.verifier.now();
    let mine = write(&next.db, &guest.actor, "chn_next", now).await;
    let theirs = write(&env.state.db, &guest.actor, "chn_first", now).await;
    assert_eq!(mine, upgraded(handle_of(&guest), "bob"));
    assert_eq!(theirs, mine);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
}

#[tokio::test]
async fn an_older_releases_unguarded_write_after_rekeying_keeps_the_guests_name() {
    // The documented residual (decision 0040, *Moving from the fence*): a
    // write an older process sent unguarded, landing after the guest's
    // upgrade finished. Nothing refuses it and nothing moves it; no one
    // can sign as the guest, and its handle is never given out again.
    let (env, guest, bob) = merged().await;
    let now = env.state.verifier.now();
    unguarded(&env, &marker(&guest.actor, "chn_old", "msg_x", now)).await;
    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 0);
    assert_eq!(markers_of(&env, &guest.actor).await, 1);
    assert_eq!(markers_of(&env, &bob.actor).await, 0);
}

#[tokio::test]
async fn tombstones_of_every_release_refuse_writes_naming_their_guest() {
    let (env, _alice, _chan, _guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let now = env.state.verifier.now();
    // One written by a release before the watch (no schedule), and one by
    // a release with it.
    let before = Ql::new(
        "UpgradedGuest.create({ guest: \"guest_old\", kind: \"merge\", target: \"bob\", finished_at: ",
    )
    .unix_seconds(now)
    .raw(" })");
    let watched = Ql::new(
        "UpgradedGuest.create({ guest: \"guest_watched\", kind: \"merge\", target: \"bob\", finished_at: ",
    )
    .unix_seconds(now)
    .raw(", watch_due: ")
    .unix_seconds(now + RESUME_AFTER_SECS)
    .raw(", watch_every: ")
    .int(RESUME_AFTER_SECS)
    .raw(" })");
    for q in [&before, &watched] {
        env.state.db.execute(q).await.unwrap();
    }
    for g in ["guest_old", "guest_watched"] {
        let actor = format!("{g}@providera.com");
        let refused = write(&env.state.db, &actor, "chn_x", now).await;
        assert_eq!(refused, upgraded(g, "bob"));
        assert_eq!(markers_of(&env, &actor).await, 0);
    }
}

#[tokio::test]
async fn a_tombstone_is_written_without_the_retired_watch_fields() {
    let (env, guest, _bob) = merged().await;
    let g = handle_of(&guest);
    let t = tombstone::find(&env.state.db, g).await.unwrap().unwrap();
    assert_eq!((t.kind, t.target.as_str()), (Kind::Merge, "bob"));
    let q = Ql::new("UpgradedGuest.filter(.guest == ").str(g).raw(")");
    let rows = env.state.db.fetch::<Value>(&q).await.unwrap();
    assert_eq!(rows.len(), 1);
    let fields = &rows[0].data;
    assert!(fields.get("finished_at").is_some(), "{fields}");
    assert!(fields.get("watch_due").is_none(), "{fields}");
    assert!(fields.get("watch_every").is_none(), "{fields}");
}
