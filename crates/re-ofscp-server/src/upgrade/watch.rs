//! The watch: a registry pass for every upgraded guest, at growing
//! intervals, for good (docs/decisions/0032, *Writes that land late*).
//!
//! The fence re-keys a write naming an upgraded guest once its round trip
//! is over, which is after the write was applied when an answer came back.
//! When none did (the client gave up, the connection broke, or the process
//! died), the database may still apply the write at any later time: a
//! query waits for an execution slot for as long as the slots are busy,
//! before its time budget starts, and commits after the budget's last
//! check, and a closed connection does not cancel it. No interval after
//! the upgrade, nor any count of writes this process sent, bounds when it
//! lands. So nothing here assumes one: every tombstone carries a schedule
//! (`watch_due`, `watch_every`), and a pass falls due, first
//! [`tombstone::WATCH_FIRST_SECS`] after the upgrade finished, then at
//! twice the last interval, up to [`tombstone::WATCH_MAX_SECS`], and never
//! stops. A row stored under the guest's name at any time is re-keyed by
//! the next pass after it. The fence starts the schedule over whenever it
//! sees a write naming the guest ([`tombstone::rewatch`]): a write whose
//! round trip failed is noted too, so one that may still land soon gets
//! passes soon after; one a crash left unnoted waits for the schedule.
//!
//! The schedule is in the database, so it survives a restart and any
//! number of processes share it: each takes a due pass by compare-and-set
//! ([`tombstone::claim`]), which also puts the pass off, so a process that
//! dies mid-pass leaves it due again soon.

use super::{UpgradeError, Upgrades, record, run, tombstone};
use crate::AppState;
use crate::db::DbError;

/// Watch passes a sweep runs at most, the longest-due first.
const WATCH_BATCH: usize = 20;

impl Upgrades {
    /// Run up to a batch of the watch passes due at `now`. Returns how
    /// many ran. A pass that fails stays due, [`tombstone::WATCH_FIRST_SECS`]
    /// later.
    pub async fn watch_due(state: &AppState, now: i64) -> Result<usize, DbError> {
        let mut ran = 0;
        for w in tombstone::due(&state.db, now, WATCH_BATCH).await? {
            let guest = &w.tombstone.guest;
            match Self::watch_one(state, &w, now).await {
                Ok(true) => ran += 1,
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, guest, "watching an upgraded guest failed"),
            }
        }
        Ok(ran)
    }

    /// Run `w`'s due pass, under the guest's turn: whether it ran (not if
    /// another process or the fence took it first, or the upgrade is still
    /// finishing, whose own passes come later).
    async fn watch_one(
        state: &AppState,
        w: &tombstone::Watched,
        now: i64,
    ) -> Result<bool, UpgradeError> {
        let guest = &w.tombstone.guest;
        let _turn = state.upgrades.turn(guest).await;
        let db = &state.db;
        if !tombstone::claim(db, w, now).await? {
            return Ok(false);
        }
        // An upgrade still finishing (its tombstone is written first) is
        // driven by its own run: this pass is put off, as claimed. A
        // settling one is finished, and gets the pass.
        if record::get(db, guest)
            .await?
            .is_some_and(|r| r.stage != record::Stage::Settling)
        {
            return Ok(false);
        }
        run::watch_pass(state, &w.tombstone).await?;
        tombstone::advance(db, guest, now, tombstone::next_interval(w.every)).await?;
        Ok(true)
    }

    /// Give every tombstone written before the watch existed a watch, its
    /// first pass due at `now`. Run by [`Self::sweep_forever`] until it
    /// has succeeded once. Returns how many it gave one.
    pub async fn watch_unwatched(state: &AppState, now: i64) -> Result<usize, DbError> {
        let unwatched = tombstone::unwatched(&state.db).await?;
        for guest in &unwatched {
            tombstone::start_watch(&state.db, guest, now).await?;
        }
        Ok(unwatched.len())
    }
}
