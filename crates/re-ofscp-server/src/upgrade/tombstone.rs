//! What a finished upgrade leaves: an `UpgradedGuest` row per guest that
//! was claimed or merged, kept for good (docs/decisions/0032, 0040). It
//! names the account the guest became, so a write refused by the guest's
//! guard can say so (`DbError::GuestUpgraded`), and a privacy list naming
//! the guest is saved under its target; and it keeps the guest's handle
//! from ever being given to a new guest.

use serde::Deserialize;

use super::record::Kind;
use crate::db::{Db, DbError, Ql};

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

/// Record that `guest` became, or was merged into, `target`, at `now`.
/// Idempotent: a rerun finds the row there. (`watch_due` and
/// `watch_every`, retired by decision 0040, are no longer written.)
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
