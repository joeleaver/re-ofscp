//! Recounting media usage (docs/decisions/0029 *Quota*).
//!
//! An account's `MediaUsage` is charged after an upload's row exists and
//! recounted from its rows after one is gone, so a crash between the two
//! steps, or any other write that stops half-way, leaves it too high until
//! that account next gives bytes back, and a guest merge cut short leaves
//! the target short until it is rerun (decision 0032). This task corrects
//! both without waiting: it sets each account's usage to the bytes of its
//! `Upload` rows.
//!
//! A single look cannot tell drift from work in flight: an upload that has
//! created its row but not yet been charged, or a removal that has
//! deleted its row but not yet been recounted, looks the same as a crash.
//! Correcting the first would over-count once its charge lands. So an
//! account is corrected only when two looks at least [`RECOUNT_GRACE_SECS`]
//! apart find the very same usage and the very same row total, and the
//! correction is a compare-and-set on that usage. Work in flight changes
//! one of the two well within that time; drift does not. If a step ever
//! stalled for longer, the next looks see the new difference and correct
//! that too: the recount converges in both directions.
//!
//! Each pass visits a batch of accounts not recounted since the current
//! cycle began, marking each as it goes (`MediaUsage.recounted_at`), the
//! way the other sweepers page by state rather than by offset. A cycle ends
//! when a pass finds fewer than a batch left; the next begins then.
//!
//! An account with `Upload` rows but no `MediaUsage` row at all (a caller
//! that wrote rows without charging) would never be listed that way, so
//! each pass also reads the next page of `Upload` rows and gives any
//! uploader without a usage row one of zero, which the recount then
//! corrects like any other. The pages wrap around, so every row is read
//! once per sweep of the whole table. They are by offset over an
//! unordered result (the pinned rhypedb has no `order_by`), so a row
//! created or deleted meanwhile can make a page skip one; a later sweep
//! reads it.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::Media;
use super::rows::UsageRow;
use crate::db::DbError;

/// How often a recount pass runs.
pub const RECOUNT_INTERVAL: Duration = Duration::from_secs(600);

/// How long a difference must last, unchanged, before it is corrected.
pub const RECOUNT_GRACE_SECS: i64 = 600;

/// `Upload` rows read per pass, looking for uploaders with no usage row.
const UPLOAD_SCAN: usize = 2000;

/// Accounts visited per pass.
const RECOUNT_BATCH: usize = 500;

/// A difference seen between an account's usage and its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    usage: i64,
    rows: i64,
    at: i64,
}

/// A difference remembered, with the cycle that last looked at it.
#[derive(Debug, Clone, Copy)]
struct Remembered {
    seen: Seen,
    cycle: i64,
}

/// What the recount remembers between passes.
#[derive(Debug)]
struct State {
    /// When the current cycle began: accounts recounted before it are due.
    cycle: Option<i64>,
    /// Where the next page of `Upload` rows starts.
    upload_offset: u64,
    /// Differences seen once, by account, awaiting a second look. An entry
    /// that a whole cycle passed without looking at (its account gone, say)
    /// is forgotten when that cycle ends.
    seen: HashMap<String, Remembered>,
}

/// The recount's memory, kept with [`Media`]. Lost on restart, which only
/// delays a correction by one look.
#[derive(Debug)]
pub struct Recount {
    state: Mutex<State>,
}

impl Default for Recount {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                cycle: None,
                upload_offset: 0,
                seen: HashMap::new(),
            }),
        }
    }
}

impl Recount {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while holding it leaves nothing half-written that matters.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RecountPass {
    /// Accounts looked at.
    pub visited: usize,
    /// Accounts whose usage was corrected.
    pub corrected: usize,
    /// Uploaders given a usage row they lacked.
    pub adopted: usize,
}

/// What to do about one account, given its usage, its rows' total, what an
/// earlier look saw and the time now.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// They agree.
    Agrees,
    /// They differ, as an earlier look found at least the grace ago: set
    /// the usage to the rows' total.
    Correct,
    /// They differ, and not yet for long enough: remember this look.
    Wait(Seen),
}

fn judge(usage: i64, rows: i64, earlier: Option<Seen>, now: i64) -> Verdict {
    if usage == rows {
        return Verdict::Agrees;
    }
    match earlier {
        Some(s) if s.usage == usage && s.rows == rows => {
            if now.saturating_sub(s.at) >= RECOUNT_GRACE_SECS {
                Verdict::Correct
            } else {
                Verdict::Wait(s)
            }
        }
        _ => Verdict::Wait(Seen {
            usage,
            rows,
            at: now,
        }),
    }
}

impl Media {
    /// One recount pass at `now` (unix seconds).
    pub async fn recount_usage(&self, now: i64) -> Result<RecountPass, DbError> {
        let mut pass = RecountPass::default();
        // Before listing, so an account adopted now is recounted this pass.
        match self.adopt_uploaders().await {
            Ok(n) => pass.adopted = n,
            Err(e) => tracing::warn!(
                error = e.kind(),
                "looking for uploaders without media usage failed"
            ),
        }
        let cycle = *self.recount.lock().cycle.get_or_insert(now);
        let due = self.rows.usage_due(cycle, RECOUNT_BATCH).await?;
        for row in &due {
            match self.recount_one(row, cycle, now).await {
                Ok(corrected) => {
                    pass.visited += 1;
                    pass.corrected += usize::from(corrected);
                }
                Err(e) => {
                    tracing::warn!(
                        error = e.kind(),
                        "recounting an account's media usage failed"
                    );
                    // Mark it anyway, so an account that keeps failing is
                    // retried next cycle rather than holding the batch's
                    // place from everyone behind it.
                    if let Err(e) = self.rows.mark_recounted(&row.owner, now).await {
                        tracing::warn!(
                            error = e.kind(),
                            "marking a failed media usage recount failed"
                        );
                    }
                }
            }
        }
        if due.len() < RECOUNT_BATCH {
            let mut state = self.recount.lock();
            state.cycle = None;
            state.seen.retain(|_, r| r.cycle == cycle);
        }
        Ok(pass)
    }

    /// Read the next page of `Upload` rows and give each uploader without a
    /// usage row one of zero. How many were given one.
    async fn adopt_uploaders(&self) -> Result<usize, DbError> {
        let offset = self.recount.lock().upload_offset;
        let page = self.rows.uploaders(offset, UPLOAD_SCAN).await?;
        let mut adopted = 0;
        for owner in page.iter().collect::<BTreeSet<_>>() {
            // One failing uploader must not hold the scan on this page for
            // everyone after it: log it and go on; the next sweep retries.
            match self.rows.adopt_usage(owner).await {
                Ok(true) => {
                    tracing::info!("gave an uploader without media usage a usage row");
                    adopted += 1;
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(
                    error = e.kind(),
                    "giving an uploader a media usage row failed"
                ),
            }
        }
        self.recount.lock().upload_offset = if page.len() < UPLOAD_SCAN {
            0
        } else {
            offset.saturating_add(page.len() as u64)
        };
        Ok(adopted)
    }

    /// Look at one account. Whether its usage was corrected.
    async fn recount_one(&self, row: &UsageRow, cycle: i64, now: i64) -> Result<bool, DbError> {
        let rows = self.rows.uploaded_bytes(&row.owner).await?;
        let earlier = self.recount.lock().seen.get(&row.owner).map(|r| r.seen);
        let (to, seen) = match judge(row.bytes, rows, earlier, now) {
            Verdict::Agrees => (row.bytes, None),
            Verdict::Correct => (rows, None),
            Verdict::Wait(s) => (row.bytes, Some(s)),
        };
        let held = self.rows.recounted(&row.owner, row.bytes, to, now).await?;
        {
            let mut state = self.recount.lock();
            match (held, seen) {
                // It changed since it was read: whatever was seen is stale.
                (false, _) | (true, None) => state.seen.remove(&row.owner),
                (true, Some(seen)) => state
                    .seen
                    .insert(row.owner.clone(), Remembered { seen, cycle }),
            };
        }
        if !held {
            self.rows.mark_recounted(&row.owner, now).await?;
            return Ok(false);
        }
        let corrected = to != row.bytes;
        if corrected {
            tracing::info!(
                from = row.bytes,
                to,
                "corrected an account's media usage from its uploads"
            );
        }
        Ok(corrected)
    }

    /// Run [`Self::recount_usage`] every [`RECOUNT_INTERVAL`] until the task
    /// is dropped.
    pub async fn recount_forever(self: Arc<Self>) {
        let mut tick = tokio::time::interval(RECOUNT_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let now = self.clock.now().unix_timestamp();
            match self.recount_usage(now).await {
                Ok(RecountPass {
                    corrected: 0,
                    adopted: 0,
                    ..
                }) => {}
                Ok(p) => tracing::info!(
                    visited = p.visited,
                    corrected = p.corrected,
                    adopted = p.adopted,
                    "recounted media usage"
                ),
                Err(e) => tracing::warn!(error = e.kind(), "recounting media usage failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_000_000;

    #[test]
    fn agreement_needs_nothing() {
        assert_eq!(judge(5, 5, None, T), Verdict::Agrees);
        let s = Seen {
            usage: 9,
            rows: 5,
            at: 0,
        };
        assert_eq!(judge(5, 5, Some(s), T), Verdict::Agrees);
    }

    #[test]
    fn a_first_difference_is_only_remembered() {
        let seen = Seen {
            usage: 9,
            rows: 5,
            at: T,
        };
        assert_eq!(judge(9, 5, None, T), Verdict::Wait(seen));
    }

    #[test]
    fn the_same_difference_after_the_grace_is_corrected() {
        let s = Seen {
            usage: 9,
            rows: 5,
            at: T,
        };
        assert_eq!(
            judge(9, 5, Some(s), T + RECOUNT_GRACE_SECS - 1),
            Verdict::Wait(s)
        );
        assert_eq!(
            judge(9, 5, Some(s), T + RECOUNT_GRACE_SECS),
            Verdict::Correct
        );
    }

    #[test]
    fn a_changed_difference_starts_again() {
        let s = Seen {
            usage: 9,
            rows: 5,
            at: T,
        };
        let later = T + 10 * RECOUNT_GRACE_SECS;
        let usage_moved = Seen {
            usage: 12,
            rows: 5,
            at: later,
        };
        assert_eq!(judge(12, 5, Some(s), later), Verdict::Wait(usage_moved));
        let rows_moved = Seen {
            usage: 9,
            rows: 8,
            at: later,
        };
        assert_eq!(judge(9, 8, Some(s), later), Verdict::Wait(rows_moved));
    }

    #[test]
    fn under_counts_are_corrected_too() {
        let s = Seen {
            usage: 3,
            rows: 5,
            at: T,
        };
        assert_eq!(
            judge(3, 5, Some(s), T + RECOUNT_GRACE_SECS),
            Verdict::Correct
        );
    }
}
