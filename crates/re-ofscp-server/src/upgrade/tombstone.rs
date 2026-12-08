//! What a finished upgrade leaves: an `UpgradedGuest` row per guest that
//! was claimed or merged, kept for good (docs/decisions/0032, *Writes that
//! land late*). It maps the guest to the account it became, so the fence
//! can re-key a write that names the guest after its upgrade, and it keeps
//! the guest's handle from ever being given to a new guest.
//!
//! It also carries the guest's watch schedule (`watch.rs`): when its next
//! registry pass is due, and the interval that led there.

use serde::Deserialize;

use super::record::Kind;
use crate::db::{Db, DbError, Ql, key_range};
use crate::timefmt;

/// The watch's first interval, and the one it goes back to whenever the
/// fence sees a write naming the guest: as long as an unworked upgrade
/// waits for the sweeper ([`super::RESUME_AFTER_SECS`]).
pub const WATCH_FIRST_SECS: i64 = super::RESUME_AFTER_SECS;

/// The longest interval between two of a guest's watch passes: a week.
pub const WATCH_MAX_SECS: i64 = 7 * 24 * 60 * 60;

/// The interval after one of `every` seconds: twice as long, within
/// [`WATCH_FIRST_SECS`]..=[`WATCH_MAX_SECS`].
pub fn next_interval(every: i64) -> i64 {
    every
        .saturating_mul(2)
        .clamp(WATCH_FIRST_SECS, WATCH_MAX_SECS)
}

/// A guest that was claimed or merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    /// The guest's handle.
    pub guest: String,
    /// Claim or merge.
    pub kind: Kind,
    /// The account it became or was merged into (a handle).
    pub target: String,
}

/// A tombstone whose watch pass is due ([`due`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// The tombstone.
    pub tombstone: Tombstone,
    /// When its pass fell due (unix seconds): what [`claim`] compares.
    pub due: i64,
    /// The interval that led there, in seconds.
    pub every: i64,
}

#[derive(Deserialize)]
struct Row {
    guest: String,
    kind: String,
    target: String,
}

impl Row {
    fn decode(self) -> Result<Tombstone, DbError> {
        Ok(Tombstone {
            guest: self.guest,
            kind: Kind::parse(&self.kind)?,
            target: self.target,
        })
    }
}

#[derive(Deserialize)]
struct WatchedRow {
    guest: String,
    kind: String,
    target: String,
    watch_due: String,
    watch_every: i64,
}

impl WatchedRow {
    fn decode(self) -> Result<Watched, DbError> {
        let due = timefmt::unix(&self.watch_due).ok_or_else(|| {
            DbError::Decode(format!("tombstone of {}: bad watch_due", self.guest))
        })?;
        let tombstone = Row {
            guest: self.guest,
            kind: self.kind,
            target: self.target,
        }
        .decode()?;
        Ok(Watched {
            tombstone,
            due,
            every: self.watch_every,
        })
    }
}

/// Tombstones read a query by [`due`] and [`unwatched`].
const UNWATCHED_PAGE: usize = 500;

#[derive(Deserialize)]
struct ScheduleRow {
    guest: String,
    #[serde(default)]
    watch_due: Option<String>,
}

/// Record that `guest` became, or was merged into, `target`, its watch's
/// first pass due [`WATCH_FIRST_SECS`] from `now`. Idempotent: a rerun
/// finds the row there.
pub async fn create(
    db: &Db,
    guest: &str,
    kind: Kind,
    target: &str,
    now: i64,
) -> Result<(), DbError> {
    let q = Ql::new("UpgradedGuest.create({ guest: ")
        .str(guest)
        .raw(", kind: ")
        .str(kind.as_str())
        .raw(", target: ")
        .str(target)
        .raw(", finished_at: ")
        .unix_seconds(now)
        .raw(", watch_due: ")
        .unix_seconds(now.saturating_add(WATCH_FIRST_SECS))
        .raw(", watch_every: ")
        .int(WATCH_FIRST_SECS)
        .raw(" })");
    match db.write_one_object(&q).await {
        Ok(_) => Ok(()),
        Err(DbError::Conflict(_)) if find(db, guest).await?.is_some() => Ok(()),
        Err(e) => Err(e),
    }
}

/// What `guest` was upgraded to, if it was.
pub async fn find(db: &Db, guest: &str) -> Result<Option<Tombstone>, DbError> {
    let q = Ql::new("UpgradedGuest.filter(.guest == ")
        .str(guest)
        .raw(")");
    match db.fetch::<Row>(&q).await?.into_iter().next() {
        Some(r) => r.data.decode().map(Some),
        None => Ok(None),
    }
}

/// Which of `guests` (handles, at most a few hundred) were upgraded.
pub async fn find_many(db: &Db, guests: &[String]) -> Result<Vec<Tombstone>, DbError> {
    let Some((first, rest)) = guests.split_first() else {
        return Ok(Vec::new());
    };
    let mut q = Ql::new("UpgradedGuest.filter(.guest == ").str(first);
    for g in rest {
        q = q.raw(" || .guest == ").str(g);
    }
    db.fetch::<Row>(&q.raw(")"))
        .await?
        .into_iter()
        .map(|r| r.data.decode())
        .collect()
}

/// The `limit` tombstones whose watch pass has been due longest at `now`.
///
/// rhypedb promises no order for a filter's results (and has no
/// `.order_by` at the pinned commit), so a plain `.limit` could hand back
/// the same due rows every sweep and leave others waiting while they
/// fail. Every due row is read instead, by ranges of `guest`
/// ([`key_range`]), and the longest-due taken: a sweep that cannot run
/// every due pass leaves the most recent, so none waits behind the rest.
pub async fn due(db: &Db, now: i64, limit: usize) -> Result<Vec<Watched>, DbError> {
    let rows = key_range::read_all(
        UNWATCHED_PAGE,
        |r: &WatchedRow| r.guest.as_str(),
        |after, through, page| async move {
            let q = Ql::new("UpgradedGuest.filter(.watch_due <= ")
                .unix_seconds(now)
                .raw(" && .guest > ")
                .str(&after);
            let q = match through {
                Some(t) => q.raw(" && .guest <= ").str(&t),
                None => q,
            };
            let q = q.raw(").limit(").uint(page).raw(")");
            Ok(db
                .fetch::<WatchedRow>(&q)
                .await?
                .into_iter()
                .map(|r| r.data)
                .collect())
        },
    )
    .await?;
    let mut due = rows
        .into_iter()
        .map(WatchedRow::decode)
        .collect::<Result<Vec<_>, _>>()?;
    due.sort_by(|a, b| (a.due, &a.tombstone.guest).cmp(&(b.due, &b.tombstone.guest)));
    due.truncate(limit);
    Ok(due)
}

/// Take `w`'s due pass for this run: its pass is put off to
/// [`WATCH_FIRST_SECS`] from `now` (when it falls due again should the run
/// stop before [`advance`]), unless another process, or the fence, moved
/// it since it was read. Whether it was taken.
pub async fn claim(db: &Db, w: &Watched, now: i64) -> Result<bool, DbError> {
    let q = by_due(&w.tombstone.guest, w.due)
        .raw(").update({ watch_due: ")
        .unix_seconds(now.saturating_add(WATCH_FIRST_SECS))
        .raw(" })");
    Ok(!db.write_one_object(&q).await?.into_objects().is_empty())
}

/// After the pass of `w`, claimed at `now`: the next one is due `every`
/// seconds from `now`, unless the fence moved it meanwhile (its reset
/// stands). The guard is the claim's `watch_due` and `w`'s interval: a
/// reset in the very second of the claim writes the same `watch_due`, but
/// its interval differs unless `w`'s was the first one already, when
/// overwriting it costs one doubled interval (`2 * WATCH_FIRST_SECS`).
pub async fn advance(db: &Db, w: &Watched, now: i64, every: i64) -> Result<(), DbError> {
    let q = by_due(&w.tombstone.guest, now.saturating_add(WATCH_FIRST_SECS))
        .raw(" && .watch_every == ")
        .int(w.every)
        .raw(").update({ watch_due: ")
        .unix_seconds(now.saturating_add(every))
        .raw(", watch_every: ")
        .int(every)
        .raw(" })");
    db.write_one_object(&q).await.map(drop)
}

/// The fence saw a write naming `guest`: its watch starts over, the next
/// pass [`WATCH_FIRST_SECS`] from `now`. Changes nothing when `guest` has
/// no tombstone (its upgrade has not finished).
pub async fn rewatch(db: &Db, guest: &str, now: i64) -> Result<(), DbError> {
    let q = Ql::new("UpgradedGuest.filter(.guest == ")
        .str(guest)
        .raw(").update({ watch_due: ")
        .unix_seconds(now.saturating_add(WATCH_FIRST_SECS))
        .raw(", watch_every: ")
        .int(WATCH_FIRST_SECS)
        .raw(" })");
    db.write_one_object(&q).await.map(drop)
}

/// The tombstones written before the watch existed (no `watch_due`),
/// however many. rhypedb's filters match no absent field (not even
/// `== null`), so the whole table is read, by ranges of `guest`, each
/// whole in one query ([`key_range::read_all`]).
pub async fn unwatched(db: &Db) -> Result<Vec<String>, DbError> {
    let rows = key_range::read_all(
        UNWATCHED_PAGE,
        |r: &ScheduleRow| r.guest.as_str(),
        |after, through, limit| async move {
            let q = Ql::new("UpgradedGuest.filter(.guest > ").str(&after);
            let q = match through {
                Some(t) => q.raw(" && .guest <= ").str(&t),
                None => q,
            };
            let q = q.raw(").limit(").uint(limit).raw(")");
            Ok(db
                .fetch::<ScheduleRow>(&q)
                .await?
                .into_iter()
                .map(|r| r.data)
                .collect())
        },
    )
    .await?;
    Ok(rows
        .into_iter()
        .filter(|r| r.watch_due.is_none())
        .map(|r| r.guest)
        .collect())
}

/// Give `guest`'s tombstone, written before the watch existed, a watch
/// whose first pass is due at `now`.
pub async fn start_watch(db: &Db, guest: &str, now: i64) -> Result<(), DbError> {
    let q = Ql::new("UpgradedGuest.filter(.guest == ")
        .str(guest)
        .raw(").update({ watch_due: ")
        .unix_seconds(now)
        .raw(", watch_every: ")
        .int(WATCH_FIRST_SECS)
        .raw(" })");
    db.write_one_object(&q).await.map(drop)
}

/// The filter, left open, of `guest`'s tombstone if its pass is still due
/// at `due`.
fn by_due(guest: &str, due: i64) -> Ql {
    Ql::new("UpgradedGuest.filter(.guest == ")
        .str(guest)
        .raw(" && .watch_due == ")
        .unix_seconds(due)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interval_doubles_from_the_first_up_to_a_week() {
        assert_eq!(next_interval(WATCH_FIRST_SECS), 2 * WATCH_FIRST_SECS);
        assert_eq!(next_interval(0), WATCH_FIRST_SECS);
        assert_eq!(next_interval(-5), WATCH_FIRST_SECS);
        assert_eq!(next_interval(WATCH_MAX_SECS - 1), WATCH_MAX_SECS);
        assert_eq!(next_interval(i64::MAX), WATCH_MAX_SECS);
    }
}
