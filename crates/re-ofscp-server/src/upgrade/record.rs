//! The durable record of a guest upgrade in flight (`GuestUpgrade` in
//! `schema.rhype`; docs/decisions/0032).
//!
//! One row per guest, `@unique` on its handle, so a guest has at most one
//! upgrade at a time, in this process or another. It names what the
//! upgrade does (claim or merge, and the target handle) and how far it got
//! (its [`Stage`]). Everything a resumed upgrade needs is here: a claim's
//! password hash and display name were decided by the request that started
//! it, and its invite hash if the registration mode asked for one.

use serde::Deserialize;

use crate::db::{Db, DbError, Ql, doc};
use crate::timefmt;

/// Which upgrade (§4.8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `POST /api/me/claim`: the guest becomes a new full account.
    Claim,
    /// `POST /api/me/merge`: the guest is folded into an existing one.
    Merge,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Kind::Claim => "claim",
            Kind::Merge => "merge",
        }
    }

    pub(crate) fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "claim" => Ok(Kind::Claim),
            "merge" => Ok(Kind::Merge),
            other => Err(DbError::Decode(format!(
                "unknown guest upgrade kind {other:?}"
            ))),
        }
    }
}

/// Why an upgrade was refused before re-keying began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The claimed handle was taken meanwhile: `409`.
    HandleTaken,
    /// The claim's invite was spent on another handle meanwhile: `403
    /// invite_required`.
    InviteRequired,
    /// The guest was disabled (revoked) or is gone: `403`.
    Revoked,
}

/// How far an upgrade got. Only [`Stage::refusable`] stages may still be
/// refused (and undone); from [`Stage::Rekeying`] on, an upgrade only goes
/// forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// A merge about to begin: the guest is frozen, and found not revoked.
    Starting,
    /// A claim reserving its new handle.
    Reserving,
    /// A claim redeeming its account invite for the new handle.
    Redeeming,
    /// Re-keying every record that names the guest.
    Rekeying,
    /// Making the account that is left, and deleting the guest.
    Finishing,
    /// Finished: one more registry pass is due, for writes that landed
    /// under the guest's name after re-keying (`run::settle`). The sweeper
    /// runs it once the record has been idle for
    /// [`super::RESUME_AFTER_SECS`]; the fence runs it at once for a late
    /// write it saw.
    Settling,
    /// Refused before re-keying began, and being undone. Written before
    /// anything is undone, so a crash part-way through the undoing never
    /// lets a resumed run carry the upgrade on.
    Refused(Refusal),
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Stage::Starting => "starting",
            Stage::Reserving => "reserving",
            Stage::Redeeming => "redeeming",
            Stage::Rekeying => "rekeying",
            Stage::Finishing => "finishing",
            Stage::Settling => "settling",
            Stage::Refused(Refusal::HandleTaken) => "refused:handle_taken",
            Stage::Refused(Refusal::InviteRequired) => "refused:invite_required",
            Stage::Refused(Refusal::Revoked) => "refused:revoked",
        }
    }

    fn parse(s: &str) -> Result<Self, DbError> {
        match s {
            "starting" => Ok(Stage::Starting),
            "reserving" => Ok(Stage::Reserving),
            "redeeming" => Ok(Stage::Redeeming),
            "rekeying" => Ok(Stage::Rekeying),
            "finishing" => Ok(Stage::Finishing),
            "settling" => Ok(Stage::Settling),
            "refused:handle_taken" => Ok(Stage::Refused(Refusal::HandleTaken)),
            "refused:invite_required" => Ok(Stage::Refused(Refusal::InviteRequired)),
            "refused:revoked" => Ok(Stage::Refused(Refusal::Revoked)),
            other => Err(DbError::Decode(format!(
                "unknown guest upgrade stage {other:?}"
            ))),
        }
    }

    /// Whether the upgrade may still be refused and undone.
    pub fn refusable(self) -> bool {
        matches!(self, Stage::Starting | Stage::Reserving | Stage::Redeeming)
    }
}

/// An upgrade in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The guest's handle.
    pub guest: String,
    /// Claim or merge.
    pub kind: Kind,
    /// The handle the guest becomes (claim) or is merged into (merge).
    pub target: String,
    /// How far it got.
    pub stage: Stage,
    /// A claim's password hash (empty for a merge).
    pub password_hash: String,
    /// A claim's new display name, if it gave one.
    pub display_name: Option<String>,
    /// A claim's account invite hash, if the registration mode asked for
    /// one.
    pub invite_hash: Option<String>,
}

impl Record {
    /// The stage an upgrade of this kind starts at.
    pub fn first_stage(kind: Kind) -> Stage {
        match kind {
            Kind::Claim => Stage::Reserving,
            Kind::Merge => Stage::Starting,
        }
    }
}

#[derive(Deserialize)]
struct Row {
    guest: String,
    kind: String,
    target: String,
    stage: String,
    #[serde(default)]
    password_hash: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    invite_hash: Option<String>,
}

impl Row {
    fn decode(self) -> Result<Record, DbError> {
        Ok(Record {
            guest: self.guest,
            kind: Kind::parse(&self.kind)?,
            target: self.target,
            stage: Stage::parse(&self.stage)?,
            password_hash: self.password_hash.unwrap_or_default(),
            display_name: self.display_name.filter(|d| !d.is_empty()),
            invite_hash: self.invite_hash.filter(|h| !h.is_empty()),
        })
    }
}

fn by_guest(guest: &str) -> Ql {
    Ql::new("GuestUpgrade.filter(.guest == ").str(guest)
}

/// What [`create`] found.
#[derive(Debug)]
pub enum Created {
    /// The record was written.
    New,
    /// The guest already has an upgrade in flight: this one.
    Existing(Record),
}

/// Write `r`, unless the guest already has an upgrade in flight. The
/// record gets a fresh revision, so a final pass that read an earlier
/// record of the guest's (deleted since, and this one made by a fence)
/// cannot delete this one ([`delete_settled`]).
pub async fn create(db: &Db, r: &Record, now: i64) -> Result<Created, DbError> {
    let q = Ql::new("GuestUpgrade.create({ guest: ")
        .str(&r.guest)
        .raw(", kind: ")
        .str(r.kind.as_str())
        .raw(", target: ")
        .str(&r.target)
        .raw(", stage: ")
        .str(r.stage.as_str())
        .raw(", password_hash: ")
        .str(&r.password_hash)
        .raw(", display_name: ")
        .str(r.display_name.as_deref().unwrap_or(""))
        .raw(", invite_hash: ")
        .str(r.invite_hash.as_deref().unwrap_or(""))
        .raw(", rev: ")
        .str(&doc::new_id("rev_")?)
        .raw(", started_at: ")
        .unix_seconds(now)
        .raw(", updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    for _ in 0..4 {
        match db.execute(&q).await {
            Ok(()) => return Ok(Created::New),
            Err(DbError::Conflict(_) | DbError::Contended(_)) => {
                if let Some(existing) = get(db, &r.guest).await? {
                    return Ok(Created::Existing(existing));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Err(DbError::Contended(format!(
        "guest upgrade of {}: its record stayed contended",
        r.guest
    )))
}

/// The upgrade in flight of `guest`, if any.
pub async fn get(db: &Db, guest: &str) -> Result<Option<Record>, DbError> {
    let q = by_guest(guest).raw(")");
    match db.fetch::<Row>(&q).await?.into_iter().next() {
        Some(row) => row.data.decode().map(Some),
        None => Ok(None),
    }
}

/// Move `guest`'s upgrade from `from` to `to` at `now`. `false` if it was
/// not at `from` (another run of it moved it on, or it is gone).
pub async fn advance(
    db: &Db,
    guest: &str,
    from: Stage,
    to: Stage,
    now: i64,
) -> Result<bool, DbError> {
    let q = by_guest(guest)
        .raw(" && .stage == ")
        .str(from.as_str())
        .raw(").update({ stage: ")
        .str(to.as_str())
        .raw(", updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    Ok(!db.write_one_object(&q).await?.into_objects().is_empty())
}

/// Record that `guest`'s upgrade is still being worked on at `now`, so the
/// sweeper leaves it to the run that is working on it.
pub async fn touch(db: &Db, guest: &str, now: i64) -> Result<(), DbError> {
    let q = by_guest(guest)
        .raw(").update({ updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    db.write_one_object(&q).await.map(drop)
}

/// Delete `guest`'s record: its refusal was undone.
pub async fn delete(db: &Db, guest: &str) -> Result<(), DbError> {
    db.execute(&by_guest(guest).raw(").delete()")).await
}

/// When a settling record was last worked on, and its revision: what the
/// sweeper's final pass reads before it begins (`run::settle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Freshness {
    /// Fresh for every record written ([`create`]), and replaced whenever
    /// the fence owes the record another pass ([`owe_pass`]). Empty only
    /// on a record an earlier release wrote.
    pub rev: String,
    /// Unix seconds.
    pub updated_at: i64,
}

#[derive(Deserialize)]
struct FreshnessRow {
    #[serde(default)]
    rev: Option<String>,
    updated_at: String,
}

/// `guest`'s record's [`Freshness`], if it has one.
pub async fn freshness(db: &Db, guest: &str) -> Result<Option<Freshness>, DbError> {
    let Some(row) = db
        .fetch::<FreshnessRow>(&by_guest(guest).raw(")"))
        .await?
        .into_iter()
        .next()
    else {
        return Ok(None);
    };
    let updated_at = timefmt::unix(&row.data.updated_at)
        .ok_or_else(|| DbError::Decode(format!("guest upgrade of {guest}: bad updated_at")))?;
    Ok(Some(Freshness {
        rev: row.data.rev.unwrap_or_default(),
        updated_at,
    }))
}

/// Record at `now` that `guest`'s settling record is owed one more pass
/// once idle: a fresh revision, so a final pass that began before this
/// leaves the record for the next ([`delete_settled`]). `false` if the
/// record is gone.
pub async fn owe_pass(db: &Db, guest: &str, now: i64) -> Result<bool, DbError> {
    let q = by_guest(guest)
        .raw(").update({ rev: ")
        .str(&doc::new_id("rev_")?)
        .raw(", updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    Ok(!db.write_one_object(&q).await?.into_objects().is_empty())
}

/// Delete `guest`'s settled record, unless the fence has owed it another
/// pass since `rev` was read ([`owe_pass`]).
pub async fn delete_settled(db: &Db, guest: &str, rev: &str) -> Result<(), DbError> {
    let q = by_guest(guest)
        .raw(" && .rev == ")
        .str(rev)
        .raw(").delete()");
    db.execute(&q).await
}

/// Which records [`stale`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pending {
    /// Upgrades not yet finished (and refusals not yet undone): resumed.
    Unfinished,
    /// Finished upgrades waiting for their settling pass.
    Settling,
}

/// Up to `limit` records of `which` nobody has worked on since `cutoff`:
/// what the sweeper resumes. Each record the sweeper takes is touched
/// first, so one that does not end leaves the window for
/// [`super::RESUME_AFTER_SECS`] and the next batch reaches others.
pub async fn stale(
    db: &Db,
    which: Pending,
    cutoff: i64,
    limit: usize,
) -> Result<Vec<Record>, DbError> {
    let q = Ql::new("GuestUpgrade.filter(.updated_at <= ")
        .unix_seconds(cutoff)
        .raw(match which {
            Pending::Unfinished => " && .stage != ",
            Pending::Settling => " && .stage == ",
        })
        .str(Stage::Settling.as_str())
        .raw(").limit(")
        .uint(limit as u64)
        .raw(")");
    db.fetch::<Row>(&q)
        .await?
        .into_iter()
        .map(|r| r.data.decode())
        .collect()
}

/// The upgrades in flight of any of `guests` (handles, at most a few
/// hundred).
pub async fn find_many(db: &Db, guests: &[String]) -> Result<Vec<Record>, DbError> {
    let Some((first, rest)) = guests.split_first() else {
        return Ok(Vec::new());
    };
    let mut q = by_guest(first);
    for g in rest {
        q = q.raw(" || .guest == ").str(g);
    }
    db.fetch::<Row>(&q.raw(")"))
        .await?
        .into_iter()
        .map(|r| r.data.decode())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_stages_round_trip() {
        for k in [Kind::Claim, Kind::Merge] {
            assert_eq!(Kind::parse(k.as_str()).unwrap(), k);
        }
        for s in [
            Stage::Starting,
            Stage::Reserving,
            Stage::Redeeming,
            Stage::Rekeying,
            Stage::Finishing,
            Stage::Settling,
            Stage::Refused(Refusal::HandleTaken),
            Stage::Refused(Refusal::InviteRequired),
            Stage::Refused(Refusal::Revoked),
        ] {
            assert_eq!(Stage::parse(s.as_str()).unwrap(), s);
        }
        assert!(Kind::parse("swap").is_err());
        assert!(Stage::parse("done").is_err());
    }

    #[test]
    fn only_an_upgrade_before_rekeying_is_refusable() {
        assert_eq!(Record::first_stage(Kind::Claim), Stage::Reserving);
        assert_eq!(Record::first_stage(Kind::Merge), Stage::Starting);
        assert!(Stage::Starting.refusable());
        assert!(Stage::Reserving.refusable() && Stage::Redeeming.refusable());
        assert!(!Stage::Rekeying.refusable() && !Stage::Finishing.refusable());
        assert!(!Stage::Settling.refusable());
        assert!(!Stage::Refused(Refusal::Revoked).refusable());
    }
}
