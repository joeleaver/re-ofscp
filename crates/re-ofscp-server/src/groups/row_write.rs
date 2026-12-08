//! Every write of a `Membership` row (docs/decisions/0020), but group
//! deletion's `ended` (`ending.rs`) and the purge (`store.rs`): a test
//! greps for any other. A guest upgrade's re-key (§4.8.1) moves and drops
//! rows through the writes here too ([`GroupStore::rekey_row`],
//! [`GroupStore::delete_row`]).
//!
//! **Versions.** A row's `transfer_id` is its version. Every write here
//! sets a fresh one, built at the send and never reused: `u:` (unmarked) or
//! `m:` (marked: a transfer to or from this member may be prepared),
//! followed by the clock in hex, a process counter and 128 random bits, so
//! two are equal only if all three are. A row the old release left without
//! one is *stamped* first ([`GroupStore::stamp`]); `legacy_transfer.rs`
//! says how its values are read.
//!
//! **Guards.** Each write of an existing row is a compare-and-set on its
//! status **and its whole version** as read, so it writes only the version
//! it was judged against, and a statement that lands late lands under its
//! original guard: a version is written at most once, so it matches at
//! most once.
//!
//! **Outcomes.** A write's outcome is known when it answered, or failed
//! with an error that had no effect ([`had_no_effect`]): [`Wrote`]. Any
//! other failure is unknown: the row is read once more, and the write is
//! taken as done only if the row bears the version this send created
//! (*proof*). Otherwise the original error is returned (`503`): it may
//! have landed, may land later, or never. Nothing is sent again, but what
//! [`crate::db::Db::write_one_object`] repeats after the server said the
//! copy before had no effect.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use re_ofscp_types::Actor;

use super::legacy_transfer::{Form, MARKED, UNMARKED, form};
use super::member_ops::joined_unix;
use super::members::{MemberRow, StoredMember, member_key, written};
use super::store::{GroupStore, status};
use crate::db::{DbError, Ql, Rekeyed, had_no_effect};

/// The `join_id` prefix of the row a transfer gives the former owner: no
/// join's take-back ever matches it.
pub(super) const OWN_JOIN: &str = "own_";

/// What a row write did, its outcome known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Wrote {
    /// It wrote the row: as written, or as re-read bearing its version.
    Row(Box<StoredMember>),
    /// It wrote nothing, and never will: its guard missed, or the server
    /// said it had no effect.
    Missed,
}

/// The one change a member edit (W4) makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Change<'a> {
    /// A new role.
    Role(&'a str),
    /// A new nickname, or none.
    Nickname(Option<&'a str>),
    /// `leaving`: no longer a membership, nor ever again.
    Leave,
}

/// The whole row a transfer gives the former owner (T3d).
#[derive(Debug, Clone, Copy)]
pub(super) struct FormerOwnerRow<'a> {
    /// Their role once they hand the group on.
    pub role: &'a str,
    /// The owner's nickname, as the group holds it.
    pub nickname: Option<&'a str>,
    /// The owner's `joinedAt` (unix seconds), kept (lost-conn/ofscp#35).
    pub joined_at: i64,
    /// An `own_…` id: no join's take-back matches it.
    pub join_id: &'a str,
}

/// How many versions this process has built.
static BUILT: AtomicU64 = AtomicU64::new(0);

/// A fresh version, marked or not (the module docs).
pub(super) fn fresh_version(marked: bool) -> Result<String, DbError> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let n = BUILT.fetch_add(1, Ordering::Relaxed);
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| DbError::Query(format!("random source: {e}")))?;
    let random: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let prefix = if marked { MARKED } else { UNMARKED };
    Ok(format!("{prefix}{secs:x}-{n:x}-{random}"))
}

/// `q` followed by `value` as a string literal, or `null`.
fn str_or_null(q: Ql, value: Option<&str>) -> Ql {
    match value {
        Some(v) => q.str(v),
        None => q.raw("null"),
    }
}

/// The open filter (no closing parenthesis) on `actor`'s row of `group_id`.
fn key(group_id: &str, actor: &Actor) -> Ql {
    Ql::new("Membership.filter(.key == ").str(&member_key(group_id, actor))
}

/// The open update of the row `read` as it was read: its status and whole
/// version, setting `version` first. `None` for a row without a version,
/// which no write may guard on (it must be stamped).
fn guarded(read: &StoredMember, version: &str) -> Option<Ql> {
    let seen = read.version.as_deref()?;
    Some(
        key(&read.group_id, &read.actor)
            .raw(" && .status == ")
            .str(&read.status)
            .raw(" && .transfer_id == ")
            .str(seen)
            .raw(").update({ transfer_id: ")
            .str(version),
    )
}

impl GroupStore {
    /// Run a one-object row write that sets `version`, and settle its
    /// outcome (the module docs).
    async fn write_row(
        &self,
        q: &Ql,
        group_id: &str,
        actor: &Actor,
        version: &str,
    ) -> Result<Wrote, DbError> {
        match self.db.write_one_object_as::<MemberRow>(q).await {
            Ok(rows) => Ok(written(rows)?.map_or(Wrote::Missed, |row| Wrote::Row(Box::new(row)))),
            Err(e) if had_no_effect(&e) => Ok(Wrote::Missed),
            Err(e) => self.prove(group_id, actor, version, e).await,
        }
    }

    /// The one re-read after an unknown outcome: done if the row bears
    /// `version`, which only this send can have written; otherwise `lost`.
    async fn prove(
        &self,
        group_id: &str,
        actor: &Actor,
        version: &str,
        lost: DbError,
    ) -> Result<Wrote, DbError> {
        match self.member_row(group_id, actor).await {
            Ok(Some(row)) if row.version.as_deref() == Some(version) => {
                Ok(Wrote::Row(Box::new(row)))
            }
            _ => Err(lost),
        }
    }

    /// **S**: give `read`, a row without a version, a marked one, guarded on
    /// its status, role and `joinedAt` as read (a field never set matches
    /// no filter, so not on the version). Changes nothing a reader sees. A
    /// second stamp may replace the first; it marks too.
    pub(super) async fn stamp(&self, read: &StoredMember) -> Result<Wrote, DbError> {
        let version = fresh_version(true)?;
        let q = key(&read.group_id, &read.actor)
            .raw(" && .status == ")
            .str(&read.status)
            .raw(" && .role == ")
            .str(&read.role)
            .raw(" && .joined_at == ")
            .unix_seconds(joined_unix(read)?)
            .raw(").update({ transfer_id: ")
            .str(&version)
            .raw(" })");
        self.write_row(&q, &read.group_id, &read.actor, &version)
            .await
    }

    /// Create `actor`'s `pending` row of `group_id`, as join `join_id`'s,
    /// at `now`, with a fresh version (marked for the former owner's row a
    /// transfer prepares, T3a; unmarked for a join's, J2). Missed if any
    /// row exists (`@unique` key).
    pub(super) async fn create_pending(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        join_id: &str,
        marked: bool,
        now: i64,
    ) -> Result<Wrote, DbError> {
        let version = fresh_version(marked)?;
        let q = Ql::new("Membership.create({ key: ")
            .str(&member_key(group_id, actor))
            .raw(", group_id: ")
            .str(group_id)
            .raw(", actor: ")
            .actor(&actor.to_string())
            .raw(", role: ")
            .str(role)
            .raw(", status: ")
            .str(status::PENDING)
            .raw(", joined_at: ")
            .unix_seconds(now)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(", join_id: ")
            .str(join_id)
            .raw(", transfer_id: ")
            .str(&version)
            .raw(" })");
        self.write_row(&q, group_id, actor, &version).await
    }

    /// **T3d**: write the former owner's row `read` whole (active, with
    /// `row`), marked, under its version as read.
    pub(super) async fn rewrite_former_owner(
        &self,
        read: &StoredMember,
        row: &FormerOwnerRow<'_>,
        now: i64,
    ) -> Result<Wrote, DbError> {
        let version = fresh_version(true)?;
        let Some(q) = guarded(read, &version) else {
            return Ok(Wrote::Missed);
        };
        let q = q
            .raw(", status: ")
            .str(status::ACTIVE)
            .raw(", role: ")
            .str(row.role)
            .raw(", joined_at: ")
            .unix_seconds(row.joined_at)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(", join_id: ")
            .str(row.join_id)
            .raw(", display_name_override: ");
        let q = str_or_null(q, row.nickname).raw(" })");
        self.write_row(&q, &read.group_id, &read.actor, &version)
            .await
    }

    /// **T4**: mark the target's row `read` under its version as read,
    /// changing nothing else.
    pub(super) async fn mark(&self, read: &StoredMember) -> Result<Wrote, DbError> {
        let version = fresh_version(true)?;
        let Some(q) = guarded(read, &version) else {
            return Ok(Wrote::Missed);
        };
        self.write_row(&q.raw(" })"), &read.group_id, &read.actor, &version)
            .await
    }

    /// **W4**: make `change` to the row `read` under its version as read,
    /// unmarked. A role change and a leaving set `updated_at` (the role's
    /// change, or when it began leaving: the sweeper goes by it).
    pub(super) async fn edit(
        &self,
        read: &StoredMember,
        change: Change<'_>,
        now: i64,
    ) -> Result<Wrote, DbError> {
        let version = fresh_version(false)?;
        let Some(q) = guarded(read, &version) else {
            return Ok(Wrote::Missed);
        };
        let q = match change {
            Change::Role(role) => q
                .raw(", role: ")
                .str(role)
                .raw(", updated_at: ")
                .unix_seconds(now),
            Change::Nickname(name) => str_or_null(q.raw(", display_name_override: "), name),
            Change::Leave => q
                .raw(", status: ")
                .str(status::LEAVING)
                .raw(", updated_at: ")
                .unix_seconds(now),
        };
        self.write_row(&q.raw(" })"), &read.group_id, &read.actor, &version)
            .await
    }

    /// **J4**: make the pending row join `join_id` wrote active, unmarked.
    /// Missed if it is gone, or is not that join's, or not pending.
    pub(super) async fn activate(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<Wrote, DbError> {
        let version = fresh_version(false)?;
        let q = key(group_id, actor)
            .raw(" && .join_id == ")
            .str(join_id)
            .raw(" && .status == ")
            .str(status::PENDING)
            .raw(").update({ transfer_id: ")
            .str(&version)
            .raw(", status: ")
            .str(status::ACTIVE)
            .raw(" })");
        self.write_row(&q, group_id, actor, &version).await
    }

    /// Delete `actor`'s row of `group_id` if it is `leaving` (T3b, J1's,
    /// W5, and a guest upgrade's clash): dead, so whichever it is may go. A
    /// delete does not say what it did; an error is the caller's to judge
    /// ([`had_no_effect`]).
    pub(crate) async fn delete_leaving(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<(), DbError> {
        let q = key(group_id, actor)
            .raw(" && .status == ")
            .str(status::LEAVING)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(drop)
    }

    /// Delete the row join `join_id` wrote while it is still pending (J3):
    /// never one anyone was told of.
    pub(super) async fn delete_pending_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<(), DbError> {
        let q = key(group_id, actor)
            .raw(" && .join_id == ")
            .str(join_id)
            .raw(" && .status == ")
            .str(status::PENDING)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(drop)
    }

    /// `read` as a row with a version: itself, or stamped first
    /// ([`Self::stamp`]). `None` when the stamp missed (the row changed).
    async fn versioned(&self, read: &StoredMember) -> Result<Option<StoredMember>, DbError> {
        if read.version.is_some() {
            return Ok(Some(read.clone()));
        }
        Ok(match self.stamp(read).await? {
            Wrote::Row(row) => Some(*row),
            Wrote::Missed => None,
        })
    }

    /// **R**, a guest upgrade's (§4.8.1): move the row `read` to `to`, with
    /// role `role`, under its status and version as read, and with a fresh
    /// version, marked as it was (a transfer prepared for the guest then
    /// meets a version it never read, and stops). Status, `joinedAt`,
    /// nickname and join are kept. [`Rekeyed::Taken`] when `to` has a row
    /// of the group already; [`Rekeyed::Changed`] when `read` changed or
    /// went.
    pub(crate) async fn rekey_row(
        &self,
        read: &StoredMember,
        to: &Actor,
        role: &str,
    ) -> Result<Rekeyed<StoredMember>, DbError> {
        let Some(read) = self.versioned(read).await? else {
            return Ok(Rekeyed::Changed);
        };
        let version = fresh_version(form(read.version.as_deref()) == Form::Marked)?;
        let Some(q) = guarded(&read, &version) else {
            return Ok(Rekeyed::Changed);
        };
        let q = q
            .raw(", key: ")
            .str(&member_key(&read.group_id, to))
            .raw(", actor: ")
            .actor(&to.to_string())
            .raw(", role: ")
            .str(role)
            .raw(" })");
        match self.db.write_one_object_as::<MemberRow>(&q).await {
            Ok(rows) => Ok(written(rows)?.map_or(Rekeyed::Changed, Rekeyed::Moved)),
            Err(DbError::Conflict(_)) => Ok(Rekeyed::Taken),
            Err(e) if had_no_effect(&e) => Ok(Rekeyed::Changed),
            Err(e) => match self.prove(&read.group_id, to, &version, e).await? {
                Wrote::Row(row) => Ok(Rekeyed::Moved(*row)),
                Wrote::Missed => Ok(Rekeyed::Changed),
            },
        }
    }

    /// **R**, a guest upgrade's (§4.8.1): delete the row `read` under its
    /// status and version as read, when the target's record wins. A delete
    /// does not say what it did: the caller reads again.
    pub(crate) async fn delete_row(&self, read: &StoredMember) -> Result<(), DbError> {
        let Some(read) = self.versioned(read).await? else {
            return Ok(());
        };
        let Some(seen) = read.version.as_deref() else {
            return Ok(());
        };
        let q = key(&read.group_id, &read.actor)
            .raw(" && .status == ")
            .str(&read.status)
            .raw(" && .transfer_id == ")
            .str(seen)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(drop)
    }

    /// The sweeper's: delete the pending rows written before `cutoff`
    /// (unix seconds), and the leaving ones left since before then.
    pub(super) async fn expire_rows(&self, cutoff: i64) -> Result<(), DbError> {
        let pending = Ql::new("Membership.filter(.status == ")
            .str(status::PENDING)
            .raw(" && .joined_at < ")
            .unix_seconds(cutoff)
            .raw(").delete()");
        let leaving = Ql::new("Membership.filter(.status == ")
            .str(status::LEAVING)
            .raw(" && .updated_at < ")
            .unix_seconds(cutoff)
            .raw(").delete()");
        // Try both, so one failing does not leave the other's rows.
        let pending = self.db.execute(&pending).await;
        let leaving = self.db.execute(&leaving).await;
        pending.and(leaving)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_fresh_and_say_whether_marked() {
        let a = fresh_version(true).unwrap();
        let b = fresh_version(true).unwrap();
        let u = fresh_version(false).unwrap();
        assert!(a.starts_with(MARKED) && b.starts_with(MARKED));
        assert!(u.starts_with(UNMARKED));
        assert_ne!(a, b);
        // Clock, counter and 128 random bits.
        let parts: Vec<&str> = a[MARKED.len()..].split('-').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2].len(), 32);
    }
}
