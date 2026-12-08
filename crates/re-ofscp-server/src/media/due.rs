//! Which uploads a sweeper pass visits, and when an upload whose removal
//! failed is tried again (docs/decisions/0029, *Revocation*).
//!
//! * [`MediaRows::due`] lists the oldest due uploads, at most a given
//!   number. rhypedb (at the pinned commit) cannot order a query, so every
//!   due row is read, a range of `upload_id` at a time, and only the
//!   oldest are kept while reading: memory is bounded by the limit plus
//!   one range, however many are due.
//! * [`MediaRows::defer_removal`] puts off an upload the object store
//!   failed to delete, for longer after each failure ([`retry_delay`]), so
//!   uploads that keep failing cannot fill every pass ahead of newer ones.

use std::collections::BinaryHeap;

use serde::Deserialize;

use super::rows::{self, MediaRows, REMOVING, SUM_PAGE, UploadRow};
use crate::db::{DbError, Ql, key_range};

/// The wait before the first retry of a removal the object store failed:
/// one sweeper interval.
pub const REMOVAL_RETRY_SECS: i64 = 60;
/// The longest wait between retries of a removal that keeps failing. An
/// upload is unserved from the moment its removal begins, so a retry only
/// frees its bytes; once an hour is soon enough, and keeps a store outage
/// from costing a pass more than its share.
pub const REMOVAL_RETRY_MAX_SECS: i64 = 60 * 60;

/// An upload the sweeper is due to visit ([`MediaRows::due`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Due {
    pub upload_id: String,
    pub sweep_at: i64,
}

/// How long to wait before retrying a removal that has now failed
/// `failures` times (at least once): [`REMOVAL_RETRY_SECS`], doubled for
/// each earlier failure, at most [`REMOVAL_RETRY_MAX_SECS`].
pub fn retry_delay(failures: i64) -> i64 {
    let doublings = u32::try_from(failures.saturating_sub(1).clamp(0, 32)).unwrap_or(32);
    REMOVAL_RETRY_SECS
        .saturating_mul(1i64 << doublings)
        .min(REMOVAL_RETRY_MAX_SECS)
}

/// The `limit` oldest of the uploads offered, by `sweep_at` then id.
struct Oldest {
    limit: usize,
    /// A max-heap: the newest kept is on top, to be dropped first.
    kept: BinaryHeap<(i64, String)>,
}

impl Oldest {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            kept: BinaryHeap::with_capacity(limit.saturating_add(1)),
        }
    }

    fn offer(&mut self, d: Due) {
        if self.limit == 0 {
            return;
        }
        let entry = (d.sweep_at, d.upload_id);
        if self.kept.len() < self.limit {
            self.kept.push(entry);
        } else if self.kept.peek().is_some_and(|newest| entry < *newest) {
            self.kept.pop();
            self.kept.push(entry);
        }
    }

    /// Oldest first.
    fn into_sorted(self) -> Vec<Due> {
        self.kept
            .into_sorted_vec()
            .into_iter()
            .map(|(sweep_at, upload_id)| Due {
                upload_id,
                sweep_at,
            })
            .collect()
    }
}

impl MediaRows {
    /// The `limit` uploads whose `sweep_at` came longest ago by `now`,
    /// oldest first (ties by id). Each due upload is read exactly once, by
    /// ranges of `upload_id`, and only the oldest `limit` are kept.
    pub async fn due(&self, now: i64, limit: usize) -> Result<Vec<Due>, DbError> {
        let db = self.db();
        let mut oldest = Oldest::new(limit);
        key_range::for_each(
            SUM_PAGE,
            |d: &Due| d.upload_id.as_str(),
            |after, through, page| async move {
                let q = Ql::new("Upload.filter(.sweep_at > 0 && .sweep_at <= ")
                    .int(now)
                    .raw(" && .upload_id > ")
                    .str(&after);
                let q = match through {
                    Some(t) => q.raw(" && .upload_id <= ").str(&t),
                    None => q,
                };
                let q = q.raw(").limit(").uint(page).raw(")");
                Ok(db
                    .fetch::<Due>(&q)
                    .await?
                    .into_iter()
                    .map(|r| r.data)
                    .collect())
            },
            |range| range.into_iter().for_each(|d| oldest.offer(d)),
        )
        .await?;
        Ok(oldest.into_sorted())
    }

    /// Put off upload `row`, whose objects the store failed to delete, by
    /// [`retry_delay`] from `now`, counting the failure. Guarded on the
    /// upload still being `removing` with the `claims` and `sweep_at` read
    /// in `row`, so it never undoes a write that landed since: another
    /// pass's own deferral or removal. (Claims and releases only touch
    /// `live` uploads; the `claims` guard is a safety net.) Whether it was
    /// written.
    pub async fn defer_removal(&self, row: &UploadRow, now: i64) -> Result<bool, DbError> {
        let failures = row.removal_failures.unwrap_or(0).max(0).saturating_add(1);
        let q = rows::upload(&row.upload_id)
            .raw(" && .state == ")
            .str(REMOVING)
            .raw(" && .claims == ")
            .int(row.claims)
            .raw(" && .sweep_at == ")
            .int(row.sweep_at)
            .raw(").update({ sweep_at: ")
            .int(now.saturating_add(retry_delay(failures)))
            .raw(", removal_failures: ")
            .int(failures)
            .raw(" })");
        self.wrote(q).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn due(id: &str, sweep_at: i64) -> Due {
        Due {
            upload_id: id.to_owned(),
            sweep_at,
        }
    }

    #[test]
    fn keeps_the_oldest_in_order_whatever_order_they_come_in() {
        let mut oldest = Oldest::new(3);
        for d in [
            due("e", 50),
            due("a", 10),
            due("d", 40),
            due("c", 10),
            due("b", 20),
            due("f", 5),
        ] {
            oldest.offer(d);
        }
        assert_eq!(
            oldest.into_sorted(),
            [due("f", 5), due("a", 10), due("c", 10)]
        );
    }

    #[test]
    fn keeps_no_more_than_its_limit() {
        let mut oldest = Oldest::new(2);
        for i in (0..1000).rev() {
            oldest.offer(due(&format!("u{i:04}"), i));
            assert!(oldest.kept.len() <= 2);
        }
        assert_eq!(oldest.into_sorted(), [due("u0000", 0), due("u0001", 1)]);
        let mut none = Oldest::new(0);
        none.offer(due("a", 1));
        assert!(none.into_sorted().is_empty());
    }

    #[test]
    fn the_retry_delay_doubles_up_to_its_cap() {
        assert_eq!(retry_delay(1), REMOVAL_RETRY_SECS);
        assert_eq!(retry_delay(2), 2 * REMOVAL_RETRY_SECS);
        assert_eq!(retry_delay(3), 4 * REMOVAL_RETRY_SECS);
        assert_eq!(retry_delay(6), 32 * REMOVAL_RETRY_SECS);
        assert_eq!(retry_delay(7), REMOVAL_RETRY_MAX_SECS);
        assert_eq!(retry_delay(1_000), REMOVAL_RETRY_MAX_SECS);
        assert_eq!(retry_delay(i64::MAX), REMOVAL_RETRY_MAX_SECS);
        // A count that was never written, or a bad one, is a first failure.
        assert_eq!(retry_delay(0), REMOVAL_RETRY_SECS);
        assert_eq!(retry_delay(-5), REMOVAL_RETRY_SECS);
    }
}
