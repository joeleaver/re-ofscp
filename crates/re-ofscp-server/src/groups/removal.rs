//! Writing one member's row: a kick, a leave, a role change, a nickname,
//! and a join's take-back (docs/decisions/0020, "W" and "B"). Each is one
//! guarded write of the row's version as judged ([`Change`]), with the
//! group read first:
//!
//! 1. **W1** reads the group (`404`), settling an old release's unfinished
//!    transfer first, and places the caller. If the target owns it, the
//!    operation says what that means (a nickname goes to the group's).
//! 2. **W2** reads the target's row and judges it (`404`, `403`); a row
//!    without a version is stamped and read again.
//! 3. **W3**, only for an active row a transfer may have marked: the group
//!    is read again and **fenced** (its revision moved), so no transfer
//!    that marked the row before can commit. Then the target must still not
//!    own it.
//! 4. **W4**, the one write, guarded on the status and version W2 read, with
//!    a fresh unmarked version.
//! 5. **W5**, for a removal: the dead (`leaving`) row is deleted. Its
//!    failure changes nothing: the sweeper deletes it later.
//!
//! An unmarked row never touches the group, so an ordinary edit costs no
//! more than one write. Every write known to have missed sends the
//! operation back to W1, which reads and judges everything again; at most
//! [`ROUNDS`] times, then `409`. An outcome nothing proves is `503`
//! (`row_write.rs`, and [`Groups::fence_for`] for the fence).

use re_ofscp_types::Actor;

use super::Groups;
use super::access::Standing;
use super::detached::News;
use super::legacy_transfer::{Form, form};
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::{GroupError, NO_GROUP};
use super::row_write::{Change, Wrote};
use crate::db::DbError;

pub(super) const KEPT_CHANGING: &str = "the membership kept changing; retry";
pub(super) use super::member_ops::NO_MEMBER;

/// How many times one operation may go back to its first step, or re-read
/// what a stamp, a settle or a miss sent it back to (section 5a.2 of the
/// design). Alone, an operation needs at most five.
pub(super) const ROUNDS: usize = 8;

/// An operation's budget of [`ROUNDS`].
#[derive(Debug)]
pub(super) struct Rounds(usize);

impl Rounds {
    pub(super) fn new() -> Self {
        Self(ROUNDS)
    }

    /// Spend one, or `409`: every statement sent so far has a known
    /// outcome, and none was the operation's effect.
    pub(super) fn spend(&mut self) -> Result<(), GroupError> {
        self.0 = self
            .0
            .checked_sub(1)
            .ok_or(GroupError::Conflict(KEPT_CHANGING))?;
        Ok(())
    }
}

/// Which of the target's rows an edit may write.
#[derive(Debug, Clone, Copy)]
pub(super) enum Mode<'a> {
    /// Their active row: a membership.
    Member,
    /// The row join `join_id` wrote, pending or active (a take-back).
    Join(&'a str),
    /// Their row, pending or active (the `remove_member` seam).
    Any,
}

/// What W1 and W2 saw of the target.
#[derive(Debug, Clone, Copy)]
pub(super) enum Seen<'a> {
    /// They own the group.
    Owner,
    /// Their row, of the kind [`Mode`] asks for.
    Row(&'a StoredMember),
    /// No such row. Judged only for the caller's own checks, which come
    /// first: whatever the verdict, the answer is then `404`.
    Absent,
}

/// What an operation makes of what it saw.
#[derive(Debug, Clone, Copy)]
pub(super) enum Verdict<'a> {
    /// Write this.
    Write(Change<'a>),
    /// Nothing to write: answer the row as it is.
    Keep,
    /// The target owns the group, and the operation goes on with that
    /// (only a nickname does).
    Owner,
}

/// What an edit did.
#[derive(Debug)]
pub(super) enum Edited {
    /// Its W4 wrote the row: as written.
    Wrote(StoredMember),
    /// It found nothing to write: the row as judged.
    Kept(StoredMember),
    /// The target owns the group, as read at W1.
    Owner(StoredGroup),
}

/// Whom an edit concerns.
#[derive(Debug, Clone, Copy)]
pub(super) struct Edit<'a> {
    pub group_id: &'a str,
    pub target: &'a Actor,
    /// Whose standing to judge by, if anyone's.
    pub caller: Option<&'a Actor>,
    pub mode: Mode<'a>,
}

/// How the fence went.
enum Fenced {
    /// Moved, or proven past: W4 may follow.
    Done,
    /// Back to W1.
    Again,
}

/// Whether `row` is one `mode` may write.
fn fits(row: &StoredMember, mode: Mode<'_>) -> bool {
    let live = row.active || row.status == super::store::status::PENDING;
    match mode {
        Mode::Member => row.active,
        Mode::Join(join_id) => live && row.join_id.as_deref() == Some(join_id),
        Mode::Any => live,
    }
}

impl Groups {
    /// Run W1 to W5 for `edit`, judging what is seen with `judge` (called
    /// afresh at every read). The caller's standing is
    /// [`Standing::Outsider`] when there is no caller.
    pub(super) async fn edit_member<'c>(
        &self,
        edit: Edit<'_>,
        rounds: &mut Rounds,
        judge: impl Fn(&StoredGroup, &Standing, Seen<'_>) -> Result<Verdict<'c>, GroupError>,
    ) -> Result<Edited, GroupError> {
        let Edit {
            group_id: gid,
            target,
            ..
        } = edit;
        'w1: loop {
            // W1.
            let group = self
                .store
                .group(gid)
                .await?
                .ok_or(GroupError::NotFound(NO_GROUP))?;
            if self.settle(&group).await? {
                rounds.spend()?;
                continue;
            }
            let (group, standing) = match edit.caller {
                Some(caller) => {
                    let placed = self.place_to_act(caller, group).await?;
                    (placed.group, placed.standing)
                }
                None => (group, Standing::Outsider),
            };
            if group.owner == *target {
                return match judge(&group, &standing, Seen::Owner)? {
                    Verdict::Owner => Ok(Edited::Owner(group)),
                    Verdict::Write(_) | Verdict::Keep => Err(GroupError::Forbidden(
                        "the owner's membership changes only by transferring ownership",
                    )),
                };
            }
            loop {
                // W2, again after a stamp.
                let row = self.store.member_row(gid, target).await?;
                let Some(row) = row.filter(|r| fits(r, edit.mode)) else {
                    judge(&group, &standing, Seen::Absent)?;
                    return Err(GroupError::NotFound(NO_MEMBER));
                };
                let change = match judge(&group, &standing, Seen::Row(&row))? {
                    Verdict::Write(change) => change,
                    Verdict::Keep => return Ok(Edited::Kept(row)),
                    Verdict::Owner => return Err(GroupError::NotFound(NO_MEMBER)),
                };
                let marked = match form(row.version.as_deref()) {
                    Form::Unversioned => {
                        rounds.spend()?;
                        // Hit or missed, the row is read again; unproven,
                        // `503`.
                        self.store.stamp(&row).await?;
                        continue;
                    }
                    Form::Marked => row.active,
                    Form::Unmarked => false,
                };
                // W3.
                if marked {
                    match self.fence_for(gid, target).await? {
                        Fenced::Done => {}
                        Fenced::Again => {
                            rounds.spend()?;
                            continue 'w1;
                        }
                    }
                }
                // W4.
                let guard = self.guard(gid, vec![News::Member(target.clone())]);
                let wrote = self.store.edit(&row, change, self.now()).await;
                guard.settle(&wrote, |w| *w == Wrote::Missed);
                match wrote? {
                    Wrote::Row(written) => {
                        if change == Change::Leave {
                            self.clear_dead_row(gid, target).await;
                        }
                        return Ok(Edited::Wrote(*written));
                    }
                    Wrote::Missed => {
                        rounds.spend()?;
                        continue 'w1;
                    }
                }
            }
        }
    }

    /// W3: read the group again and move its revision, unless `target` owns
    /// it by now. A fence whose outcome is unknown is proven by one more
    /// read: gone is `404`; owned by `target`, back to W1; at a revision
    /// past the one it was guarded on, our copy has landed or never can,
    /// and whoever moved it, a transfer that marked the row before is
    /// dead. At that revision still, it is unknown (`503`).
    async fn fence_for(&self, group_id: &str, target: &Actor) -> Result<Fenced, GroupError> {
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        if group.owner == *target {
            return Ok(Fenced::Again);
        }
        let lost = match self.store.fence(&group).await {
            Ok(Some(_)) => return Ok(Fenced::Done),
            Ok(None) => return Ok(Fenced::Again),
            Err(e) => e,
        };
        match self.store.group(group_id).await {
            Ok(None) => Err(GroupError::NotFound(NO_GROUP)),
            Ok(Some(now)) if now.owner == *target => Ok(Fenced::Again),
            Ok(Some(now)) if now.revision > group.revision => Ok(Fenced::Done),
            _ => Err(GroupError::Unknown(lost)),
        }
    }

    /// W5: delete the row a removal left `leaving`. A failure is logged:
    /// the removal is done, and the sweeper deletes the row.
    async fn clear_dead_row(&self, group_id: &str, actor: &Actor) {
        if let Err(e) = self.store.delete_leaving(group_id, actor).await {
            tracing::warn!(group = %group_id, member = %actor, error = %e,
                "deleting a removed membership failed; the sweeper will");
        }
    }

    /// End `actor`'s membership of `group_id`, pending or active (the
    /// §5.7 seam); a no-op if there is none, or no group. `409` if they own
    /// the group. Announces the change.
    pub(super) async fn remove_member_in_task(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<(), GroupError> {
        let edit = Edit {
            group_id,
            target: actor,
            caller: None,
            mode: Mode::Any,
        };
        let removed = self
            .edit_member(edit, &mut Rounds::new(), |_, _, seen| match seen {
                Seen::Owner => Err(GroupError::Conflict("the owner cannot be removed")),
                Seen::Row(_) => Ok(Verdict::Write(Change::Leave)),
                Seen::Absent => Ok(Verdict::Keep),
            })
            .await;
        match removed {
            Ok(_) | Err(GroupError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// **B**: take back the membership join `join_id` wrote for `actor`,
    /// pending or active, never a row another join wrote (judged by the
    /// join's id at every read of the row). `Ok` only if its own W4 is
    /// known to have ended that row, which then leaves no membership; the
    /// error otherwise, with nothing proven either way.
    pub(super) async fn take_back_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<(), GroupError> {
        let edit = Edit {
            group_id,
            target: actor,
            caller: None,
            mode: Mode::Join(join_id),
        };
        let taken = self
            .edit_member(edit, &mut Rounds::new(), |_, _, seen| match seen {
                // Its row may be the owner's by now, dormant: not a
                // membership to take back, nor one to vouch for.
                Seen::Owner => Err(unconfirmed("the joiner owns the group")),
                Seen::Row(_) => Ok(Verdict::Write(Change::Leave)),
                Seen::Absent => Ok(Verdict::Keep),
            })
            .await?;
        match taken {
            Edited::Wrote(_) => Ok(()),
            Edited::Kept(_) | Edited::Owner(_) => Err(unconfirmed("nothing was taken back")),
        }
    }
}

/// `503` for an operation whose effect nothing here can confirm or deny
/// (docs/decisions/0014, "Outcomes").
pub(super) fn unconfirmed(why: &str) -> GroupError {
    GroupError::Unknown(DbError::Query(format!(
        "the outcome could not be confirmed: {why}"
    )))
}
