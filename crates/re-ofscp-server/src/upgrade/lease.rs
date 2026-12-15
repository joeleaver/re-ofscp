//! The re-keying lease: no two guests are re-keyed at once
//! (docs/decisions/0040, *Re-keying is serialized*).
//!
//! One `RekeyLease` row, made on first use, names the guest whose
//! re-keying holds it. A guest's upgrade takes it in the same transaction
//! that moves the guest's status to `rekeying` ([`take`]), and gives it
//! back in the one that steps the guest back to `upgrading`
//! ([`step_back`]). A finished upgrade, whose guest row is gone, gives it
//! back once its record is deleted ([`release`]).
//!
//! **Free or held.** The lease is free when its holder is "", or names a
//! guest that is not re-keying: one whose row's status is not `rekeying`,
//! or, with no row (its upgrade finished, or an older release's record
//! left settling), one with no upgrade record left. A take from a stale
//! holder with a row is guarded on that row's status inside the same
//! transaction, so a holder that begins re-keying again meanwhile wins. A
//! holder with no row never gets one again (handles are never reused), and
//! its record is deleted only after its last registry pass, so a take that
//! finds the record gone takes the lease from a holder that is done.
//!
//! **Crashes.** A run that dies while re-keying leaves its guest
//! `rekeying` and the lease its own: no other guest is re-keyed until the
//! sweeper resumes it (`Upgrades::resume_stale`), and the resumed run
//! takes the lease again, since it names its guest.

use std::time::Duration;

use serde::Deserialize;

use super::record;
use crate::accounts::store::status;
use crate::db::txn::Txn;
use crate::db::{Db, DbError, Ql};

/// The lease row's key.
const KEY: &str = "rekey";

/// Takes or step-backs that found the lease or the guest changed under
/// them, before giving up as contended.
const ATTEMPTS: usize = 8;

/// How often a guest's upgrade waits for a held lease, the pause doubling
/// from [`WAIT_PAUSE`], before the run ends contended (about 3 seconds in
/// all: a pass is short, and the sweeper resumes it later otherwise).
const WAITS: u32 = 6;

/// The first pause while the lease is held.
const WAIT_PAUSE: Duration = Duration::from_millis(50);

#[derive(Deserialize)]
struct LeaseRow {
    holder: String,
}

#[derive(Deserialize)]
struct UserRow {
    status: String,
}

/// What [`take`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Take {
    /// The lease is the guest's, and the guest is `rekeying`.
    Taken,
    /// Another guest (this handle) is re-keying.
    Held(String),
    /// The guest has no row (deleted meanwhile): nothing to re-key it from.
    Gone,
}

/// The lease row, made if there is none yet.
async fn lease(db: &Db) -> Result<rhypedb_client::Row<LeaseRow>, DbError> {
    let read = Ql::new("RekeyLease.filter(.key == ").str(KEY).raw(")");
    for _ in 0..ATTEMPTS {
        if let Some(row) = db.fetch::<LeaseRow>(&read).await?.pop() {
            return Ok(row);
        }
        let create = Ql::new("RekeyLease.create({ key: ")
            .str(KEY)
            .raw(", holder: \"\", since: 0 })");
        match db.execute(&create).await {
            // Made, or made by someone else first: read it.
            Ok(()) | Err(DbError::Conflict(_) | DbError::Contended(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Err(DbError::Contended(
        "the re-keying lease: kept vanishing".to_owned(),
    ))
}

/// The row of the guest `handle`, if it has one.
async fn guest_row(db: &Db, handle: &str) -> Result<Option<rhypedb_client::Row<UserRow>>, DbError> {
    let q = Ql::new("User.filter(.handle == ")
        .str(handle)
        .raw(" && .guest == true)");
    Ok(db.fetch::<UserRow>(&q).await?.pop())
}

/// The compare-and-set of the lease from `holder` (as read) to `to`.
fn move_lease(id: u64, holder: &str, to: &str, now: i64) -> Ql {
    Ql::new("RekeyLease.get(")
        .uint(id)
        .raw(").filter(.holder == ")
        .str(holder)
        .raw(").update({ holder: ")
        .str(to)
        .raw(", since: ")
        .int(now)
        .raw(" })")
}

/// The statements that take the lease from `holder` for `guest`, or
/// `None` if `holder` is re-keying (module docs, *Free or held*).
async fn from_holder(db: &Db, holder: &str, guest: &str) -> Result<Option<Vec<Ql>>, DbError> {
    if holder.is_empty() || holder == guest {
        return Ok(Some(Vec::new()));
    }
    match guest_row(db, holder).await? {
        Some(h) if h.data.status == status::REKEYING => Ok(None),
        // Guarded on its status inside the transaction: a holder that
        // begins re-keying again meanwhile keeps the lease.
        Some(h) => Ok(Some(vec![
            Ql::new("User.get(")
                .uint(h.id)
                .raw(").filter(.guest == true && .status != ")
                .str(status::REKEYING)
                .raw(").update({ guest: true })"),
        ])),
        None if record::get(db, holder).await?.is_some() => Ok(None),
        None => Ok(Some(Vec::new())),
    }
}

/// Take the lease for the frozen guest `guest` and move its status to
/// `rekeying`, in one transaction, at `now`; idempotent for a guest that
/// holds it already. A lease held by another guest's re-keying is waited
/// for, a short while ([`WAITS`]).
pub async fn take(db: &Db, guest: &str, now: i64) -> Result<Take, DbError> {
    let mut pause = WAIT_PAUSE;
    let mut waits = 0;
    let mut attempts = 0;
    loop {
        let lease = lease(db).await?;
        let Some(me) = guest_row(db, guest).await? else {
            return Ok(Take::Gone);
        };
        let holder = lease.data.holder;
        let Some(mut statements) = from_holder(db, &holder, guest).await? else {
            if waits == WAITS {
                return Ok(Take::Held(holder));
            }
            waits += 1;
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2);
            continue;
        };
        if holder == guest && me.data.status == status::REKEYING {
            return Ok(Take::Taken);
        }
        statements.push(move_lease(lease.id, &holder, guest, now));
        statements.push(
            Ql::new("User.get(")
                .uint(me.id)
                .raw(").filter(.guest == true && (.status == ")
                .str(status::UPGRADING)
                .raw(" || .status == ")
                .str(status::REKEYING)
                .raw(")).update({ status: ")
                .str(status::REKEYING)
                .raw(" })"),
        );
        match db.transaction(&statements).await {
            Ok(Txn::Committed) => return Ok(Take::Taken),
            // The lease, its holder or the guest changed since read.
            Ok(Txn::Refused(_)) | Err(DbError::Contended(_)) if attempts < ATTEMPTS => {
                attempts += 1;
            }
            Ok(Txn::Refused(_)) => {
                return Err(DbError::Contended(format!(
                    "taking the re-keying lease for {guest}: it kept changing"
                )));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Take the lease for the guest `guest` whose row is gone, for an older
/// release's settling record's last pass (`run::settle`): it holds the
/// lease while the record exists, which it deletes after the pass. A
/// lease held by a guest re-keying is waited for, a short while.
pub async fn take_settling(db: &Db, guest: &str, now: i64) -> Result<Take, DbError> {
    let mut pause = WAIT_PAUSE;
    for _ in 0..=WAITS {
        let lease = lease(db).await?;
        let holder = lease.data.holder;
        match from_holder(db, &holder, guest).await? {
            Some(mut statements) => {
                if holder == guest {
                    return Ok(Take::Taken);
                }
                statements.push(move_lease(lease.id, &holder, guest, now));
                match db.transaction(&statements).await {
                    Ok(Txn::Committed) => return Ok(Take::Taken),
                    Ok(Txn::Refused(_)) | Err(DbError::Contended(_)) => continue,
                    Err(e) => return Err(e),
                }
            }
            None => {
                tokio::time::sleep(pause).await;
                pause = pause.saturating_mul(2);
            }
        }
    }
    Ok(Take::Held(lease(db).await?.data.holder))
}

/// Step the guest `guest` back from `rekeying` to `upgrading` and give
/// the lease back, in one transaction: an upgrade whose pass failed, to be
/// resumed later from a full pass. Whether the guest is frozen now (not
/// re-keying). A lease that is not the guest's is left alone.
pub async fn step_back(db: &Db, guest: &str, now: i64) -> Result<bool, DbError> {
    for _ in 0..ATTEMPTS {
        let lease = lease(db).await?;
        let mine = lease.data.holder == guest;
        let mut statements = Vec::new();
        match guest_row(db, guest).await? {
            Some(me) if me.data.status == status::REKEYING => statements.push(
                Ql::new("User.get(")
                    .uint(me.id)
                    .raw(").filter(.guest == true && .status == ")
                    .str(status::REKEYING)
                    .raw(").update({ status: ")
                    .str(status::UPGRADING)
                    .raw(" })"),
            ),
            Some(me) => {
                if mine {
                    release(db, guest).await?;
                }
                return Ok(status::is_upgrading(&me.data.status));
            }
            None => {
                return Ok(false);
            }
        }
        if mine {
            statements.push(move_lease(lease.id, guest, "", now));
        }
        match db.transaction(&statements).await {
            Ok(Txn::Committed) => return Ok(true),
            Ok(Txn::Refused(_)) | Err(DbError::Contended(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Err(DbError::Contended(format!(
        "stepping {guest} back from re-keying: it kept changing"
    )))
}

/// Give the lease back if `guest` holds it: a finished upgrade's, once
/// its record is deleted (a lease whose holder has neither row nor record
/// is free anyway; this only tidies it). Idempotent.
pub async fn release(db: &Db, guest: &str) -> Result<(), DbError> {
    let lease = lease(db).await?;
    if lease.data.holder != guest {
        return Ok(());
    }
    // A take that got there first is the outcome.
    db.transaction(&[move_lease(lease.id, guest, "", 0)])
        .await
        .map(drop)
}
