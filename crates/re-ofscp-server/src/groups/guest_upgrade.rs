//! A guest upgrade's share of the group records (§4.8.1, §5.7;
//! docs/decisions/0032, *Ownership* and *Memberships*): the guest's
//! ownerships and membership rows pass to the target through the same
//! versioned writes, guards and announcements as every other group change
//! (docs/decisions/0020), each round run as the provider's own change under
//! an edits permit (`detached.rs`).
//!
//! **H, the handover** of a group the guest owns, each round: read the
//! group (active, owned by the guest; an old release's unfinished transfer
//! is settled first), then **mark** the target's active row, if any, under
//! its version as read (stamping an unversioned one first), then one
//! compare-and-set of the group on that revision
//! ([`GroupStore::hand_over`]). It is T2, T4 and T5 of a transfer: an edit
//! or removal of the target that read the mark fences the group, so the
//! handover misses; one that read an older version misses its own write.
//! The guest needs no row afterwards.
//!
//! **U, moving a row** of the guest's, each round: stamp it if it has no
//! version; read its group, and if the row is marked **fence** the group
//! (W3), so that no transfer that read the group before can commit; then
//! the one write, under the version as read: the row re-keyed to the
//! target, or deleted where the target's standing wins. It is an edit of
//! the guest (W1 to W4).
//!
//! A write known to have missed starts its round over. [`MISSES`] of them
//! in one run end it with [`DbError::Contended`], and the upgrade resumes
//! later from a fresh read; so does a target's join still being recorded.
//! A round that wrote what it set out to and must read again (a stamp, a
//! dead row of the target's deleted) starts over too, but is no miss: each
//! such write is one-way (a stamped row is never unstamped, a deleted row
//! not brought back by the step), so it cannot repeat without end.
//! A write whose outcome is unknown ends the run with its error: every step
//! reads afresh when resumed, so a row is never dropped by mistake nor
//! moved twice.
//!
//! [`GroupStore::hand_over`]: super::store::GroupStore::hand_over

use re_ofscp_types::Actor;

use super::Groups;
use super::access::roles;
use super::detached::{Guard, News};
use super::legacy_transfer::{Form, form};
use super::member_ops::joined_unix;
use super::members::StoredMember;
use super::ops::GroupError;
use super::row_write::Wrote;
use super::store::status;
use crate::db::{DbError, had_no_effect};

/// Rows read per batch of the guest's.
const BATCH: u64 = 100;

/// Rounds whose write missed that one run takes: the last of them gives
/// up, to be resumed later from a fresh read.
const MISSES: usize = 32;

/// What one round did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Round {
    /// Its work is done: nothing of the guest's is left there.
    Done,
    /// A write of its missed (something changed under it): once more from
    /// a fresh read, counted against [`MISSES`].
    Again,
    /// It wrote what it set out to (a stamp, a dead row deleted) and must
    /// read again: once more from a fresh read, not counted.
    Progressed,
}

impl Round {
    /// The round after a preparatory write answered `wrote`: progress if
    /// it hit, a miss if it missed.
    fn after(wrote: &Wrote) -> Self {
        match wrote {
            Wrote::Row(_) => Self::Progressed,
            Wrote::Missed => Self::Again,
        }
    }
}

/// What becomes of the guest's membership row when the target already has
/// a row in the same group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clash {
    /// The guest's row is dropped: the target's active membership wins, or
    /// the guest's row is no membership itself, or the group is being
    /// deleted (`ended`).
    TargetWins,
    /// The target's row is dead (`leaving`): it is deleted, as the next
    /// write of a member deletes it (docs/decisions/0020), and the guest's
    /// active membership moves in its place.
    ReplaceDead,
    /// The target's row is another join still being recorded (`pending`):
    /// the guest's active membership must not be lost to a join that may
    /// yet be taken back, so the step waits for that join to settle (it
    /// fails, and the upgrade is resumed later).
    Wait,
}

/// The rule for a clash between the guest's row (`guest`'s status) and the
/// target's (`target`'s status).
fn clash(guest: &str, target: &str) -> Clash {
    if guest != status::ACTIVE {
        return Clash::TargetWins;
    }
    match target {
        status::LEAVING => Clash::ReplaceDead,
        status::PENDING => Clash::Wait,
        _ => Clash::TargetWins,
    }
}

/// The role the guest's row keeps on moving: its own (a claim or merge is
/// not a role change, §4.8), but a guest holding `owner` without owning the
/// group is demoted to `guest` (§5.7).
fn moved_role(row: &StoredMember) -> &str {
    if row.role == roles::OWNER {
        roles::GUEST
    } else {
        &row.role
    }
}

/// A group change's error as a step's: a database error as it is, and any
/// refusal (no permit free, or rounds spent) as [`DbError::Contended`], so
/// the upgrade is resumed later.
fn step_error(e: GroupError) -> DbError {
    match e {
        GroupError::Unknown(e) => e,
        other => DbError::Contended(format!("a guest upgrade's group change: {other}")),
    }
}

/// Counts a run's missed rounds ([`MISSES`]); a round that progressed or
/// finished is not counted.
struct Misses(usize);

impl Misses {
    fn count(&mut self, round: Round, what: &str) -> Result<(), DbError> {
        if round == Round::Again {
            self.0 += 1;
            if self.0 >= MISSES {
                return Err(DbError::Contended(format!(
                    "{what} kept changing during a guest upgrade"
                )));
            }
        }
        Ok(())
    }
}

impl Groups {
    /// Every active group `guest` owns passes to `target` (H), after every
    /// unfinished transfer of the old release from `guest` is settled
    /// (§4.8.1). A target with an active membership of the group takes
    /// its nickname and `joinedAt` as the owner's, keeps the row dormant,
    /// and is sent `member.updated` (§5.7).
    pub(crate) async fn hand_over_guests_groups(
        &self,
        guest: &Actor,
        target: &Actor,
    ) -> Result<(), DbError> {
        let mut misses = Misses(0);
        for group in self.store.transfers_from(guest).await? {
            self.edit(None, move |g| async move { g.settle(&group).await })
                .await
                .map_err(step_error)?;
        }
        loop {
            let owned = self.store.all_owned_groups(guest).await?;
            if owned.is_empty() {
                return Ok(());
            }
            for group in owned {
                let (guest, target) = (guest.clone(), target.clone());
                let round = self
                    .edit(None, move |g| async move {
                        g.hand_over(&group.id, &guest, &target).await
                    })
                    .await
                    .map_err(step_error)?;
                misses.count(round, "a group the guest owns")?;
            }
        }
    }

    /// One round of H for `group_id` (the module docs).
    async fn hand_over(
        &self,
        group_id: &str,
        guest: &Actor,
        target: &Actor,
    ) -> Result<Round, GroupError> {
        let Some(group) = self.store.group(group_id).await? else {
            return Ok(Round::Done);
        };
        if group.owner != *guest {
            return Ok(Round::Done);
        }
        // Settled or missed, which the answer does not tell apart: counted
        // as a miss, so a group that keeps changing cannot hold the run.
        if self.settle(&group).await? {
            return Ok(Round::Again);
        }
        let row = match self.store.member(group_id, target).await? {
            None => None,
            Some(row) if form(row.version.as_deref()) == Form::Unversioned => {
                return Ok(Round::after(&self.store.stamp(&row).await?));
            }
            Some(row) => match self.store.mark(&row).await? {
                Wrote::Row(marked) if marked.active => Some(*marked),
                // Proven by a re-read, but no longer a membership, or
                // changed meanwhile: read again, as it now stands.
                Wrote::Row(_) | Wrote::Missed => return Ok(Round::Again),
            },
        };
        let joined = row.as_ref().map(joined_unix).transpose()?;
        let guard = self.guard(
            group_id,
            vec![News::Member(guest.clone()), News::Member(target.clone())],
        );
        let handed = self
            .store
            .hand_over(&group, target, row.as_ref().zip(joined))
            .await;
        guard.settle(&handed, Option::is_none);
        if handed?.is_none() {
            return Ok(Round::Again);
        }
        if row.is_some() {
            // A member who became the owner: `member.updated` for it alone
            // (§5.7).
            self.announce_owner(group_id, target).await;
        }
        Ok(Round::Done)
    }

    /// Every row of `guest`'s passes to `target` (U, §4.8.1): re-keyed, or
    /// dropped where the target's standing wins ([`clash`]; in a merge,
    /// the guest's row of a group the target owns ends). `merging`: the
    /// target is an existing account.
    pub(crate) async fn move_guests_memberships(
        &self,
        guest: &Actor,
        target: &Actor,
        merging: bool,
    ) -> Result<(), DbError> {
        let mut misses = Misses(0);
        loop {
            let rows = self.store.rows_of(guest, BATCH).await?;
            if rows.is_empty() {
                return Ok(());
            }
            for row in rows {
                let target = target.clone();
                let round = self
                    .edit(None, move |g| async move {
                        g.move_row(&row, &target, merging).await
                    })
                    .await
                    .map_err(step_error)?;
                misses.count(round, "a membership of the guest's")?;
            }
        }
    }

    /// One round of U for the guest's row `row` (the module docs).
    async fn move_row(
        &self,
        row: &StoredMember,
        target: &Actor,
        merging: bool,
    ) -> Result<Round, GroupError> {
        let marked = match form(row.version.as_deref()) {
            Form::Unversioned => return Ok(Round::after(&self.store.stamp(row).await?)),
            f => f == Form::Marked,
        };
        let gid = &row.group_id;
        let group = self.store.group(gid).await?;
        // W3. A group being deleted, or gone, takes no transfer. A fence
        // whose outcome is unknown ends the run: it only moves the
        // revision, and the step reads afresh when resumed.
        if marked
            && let Some(group) = &group
            && self.store.fence(group).await?.is_none()
        {
            return Ok(Round::Again);
        }
        if merging && group.is_some_and(|g| g.owner == *target) {
            return self.drop_row(row, target).await;
        }
        match self.store.member_row(gid, target).await? {
            None => {
                let guard = self.moved_guard(row, target);
                let wrote = self.store.rekey(row, target, moved_role(row)).await;
                guard.settle(&wrote, |w| *w == Wrote::Missed);
                Ok(match wrote? {
                    Wrote::Row(_) => Round::Done,
                    // Changed, or the target's row came meanwhile.
                    Wrote::Missed => Round::Again,
                })
            }
            Some(theirs) => match clash(&row.status, &theirs.status) {
                Clash::TargetWins => self.drop_row(row, target).await,
                // Dead, so nothing to announce; not proven if lost. Either
                // way no `leaving` row of the target's is left: progress.
                Clash::ReplaceDead => match self.store.delete_leaving(gid, target).await {
                    Ok(()) => Ok(Round::Progressed),
                    Err(e) if had_no_effect(&e) => Ok(Round::Again),
                    Err(e) => Err(e.into()),
                },
                Clash::Wait => Err(GroupError::Unknown(DbError::Contended(format!(
                    "membership {gid} {target}: a join of the target is still being recorded"
                )))),
            },
        }
    }

    /// Delete the guest's row `row` under its version as read, and read it
    /// again: done once it is gone.
    async fn drop_row(&self, row: &StoredMember, target: &Actor) -> Result<Round, GroupError> {
        let guard = self.moved_guard(row, target);
        let deleted = self.store.delete_as_read(row).await;
        guard.settle(&deleted, |()| false);
        deleted?;
        Ok(
            match self.store.member_row(&row.group_id, &row.actor).await? {
                None => Round::Done,
                Some(_) => Round::Again,
            },
        )
    }

    /// The guard of a write that moves or drops `row`: the guest's
    /// membership may end and the target's begin.
    fn moved_guard(&self, row: &StoredMember, target: &Actor) -> Guard {
        self.guard(
            &row.group_id,
            vec![
                News::Member(row.actor.clone()),
                News::Member(target.clone()),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Clash, MISSES, Misses, Round, StoredMember, Wrote, clash, status as st};
    use crate::db::DbError;
    use re_ofscp_types::Actor;

    #[test]
    fn a_preparatory_write_that_landed_is_progress_and_one_that_missed_a_miss() {
        let row = StoredMember {
            group_id: "g".into(),
            actor: Actor::parse_canonical("guest_1@example.com").unwrap(),
            role: "member".into(),
            active: true,
            status: st::ACTIVE.into(),
            joined_at: "2026-12-08T00:00:00Z".into(),
            display_name: None,
            version: Some("v1".into()),
            join_id: None,
        };
        assert_eq!(Round::after(&Wrote::Row(Box::new(row))), Round::Progressed);
        assert_eq!(Round::after(&Wrote::Missed), Round::Again);
    }

    #[test]
    fn the_run_gives_up_on_its_last_allowed_miss() {
        let mut misses = Misses(0);
        for _ in 1..MISSES {
            misses.count(Round::Again, "a row").unwrap();
        }
        let gave_up = misses.count(Round::Again, "a row");
        assert!(matches!(gave_up, Err(DbError::Contended(_))), "{gave_up:?}");
    }

    #[test]
    fn rounds_that_progressed_or_finished_are_no_misses() {
        let mut misses = Misses(0);
        for _ in 0..10 * MISSES {
            misses.count(Round::Progressed, "a row").unwrap();
            misses.count(Round::Done, "a row").unwrap();
        }
        assert_eq!(misses.0, 0);
        for _ in 1..MISSES {
            misses.count(Round::Again, "a row").unwrap();
            misses.count(Round::Progressed, "a row").unwrap();
        }
        assert!(misses.count(Round::Again, "a row").is_err());
    }

    #[test]
    fn the_targets_row_wins_a_clash_only_when_it_is_a_membership() {
        assert_eq!(clash(st::ACTIVE, st::ACTIVE), Clash::TargetWins);
        assert_eq!(clash(st::ACTIVE, st::ENDED), Clash::TargetWins);
        assert_eq!(clash(st::ACTIVE, st::LEAVING), Clash::ReplaceDead);
        assert_eq!(clash(st::ACTIVE, st::PENDING), Clash::Wait);
        for target in [st::ACTIVE, st::PENDING, st::LEAVING, st::ENDED] {
            for guest in [st::PENDING, st::LEAVING, st::ENDED] {
                assert_eq!(clash(guest, target), Clash::TargetWins, "{guest} {target}");
            }
        }
    }
}
