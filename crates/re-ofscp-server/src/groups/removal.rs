//! Ending a membership (the §5.7 seam behind leave and kick), and what it
//! does about an ownership transfer to the same member running at the same
//! time (docs/decisions/0020, "Leaving during a transfer"). It relies on
//! transfers for the rest; see "What this assumes" below.
//!
//! A transfer to member B marks B's row, reads the group, checks B's row is
//! still active, and commits with a compare-and-set on the revision it read
//! (`transfer.rs`). Removing B therefore goes:
//!
//! 1. **Retire** B's row: one guarded write makes it `leaving`, which is no
//!    longer a membership, and answers the row as it was at that instant.
//!    While it is `leaving`, no transfer can mark it nor pass its check.
//! 2. If the row carried a transfer's mark, **fence** the group: move it to
//!    its next revision under that revision's claim, guarded on the owner.
//!    A transfer that passed its check before step 1 read an older
//!    revision, so it can no longer commit. If one committed first and B
//!    owns the group, the row is made active again (for the transfer's
//!    finisher) and the answer is `409`.
//!    It may also have committed, and B handed the group back, before the
//!    fence read it: the transfer's finisher then deleted the retired row,
//!    and B may be a member by the row the handing back wrote. So the fence is
//!    followed by a guarded update that says whether the retired row is
//!    still there. If not, this ended no membership (`409`).
//! 3. **Delete** the row, guarded on it still being the `leaving` row step
//!    1 wrote (its status and stamp), so a removal that stalled until the
//!    sweeper removed the row never deletes a row a rejoin wrote since.
//!
//! A pending row (a join still being recorded) is retired and deleted the
//! same way: only an update says whether it found the row, and a delete
//! that missed it would leave a join activated meanwhile. A row something
//! else holds `leaving` may yet be put back (step 2), so it is waited for.
//!
//! A join that does not hold once it may be active is taken back the same
//! way, but touches only the row it wrote ([`Groups::take_back_join`]).
//!
//! A row without a mark at step 1 can be the one an owner handing the group
//! on is given before that commits, which is no membership to end. So
//! the owner is read, `409` if it is B; then too the row is confirmed.
//!
//! No row ends nothing by itself: B may own the group, or have owned it
//! when the row was looked for and been given another since. Every change
//! of owner moves the group's revision, so the group is read before the
//! look and after it. At one revision with another owner both times, B
//! owned nothing at the look and had no row: not a member at that instant.
//! Otherwise it looks again, and ends what it then finds.
//!
//! A kick was judged against the role of the row it saw, so it retires only
//! a row of that role, and the filter of that write says so: not a row
//! whose role was changed, nor one of another role written since. The kick
//! then judges again ([`Groups::kick`]). Whatever row the person has, of
//! any role, still counts in the look above.
//!
//! # What this assumes
//!
//! By itself a removal ends only the row it retired, and one that fenced
//! stops the transfers that had passed their check by then. That its
//! success also means B neither stays nor becomes the owner by a transfer
//! already under way relies on transfers, which do not yet fully ensure it
//! (0020).

use std::time::Duration;

use re_ofscp_types::Actor;

use super::Groups;
use super::claims;
use super::detached::News;
use super::join_store::Which;
use super::members::StoredMember;
use super::ops::{GroupError, UPDATE_ATTEMPTS, lost_claim};
use super::store::status;

const TRANSFERRED_FIRST: &str = "an ownership transfer to this member completed first";

pub(super) const KEPT_CHANGING: &str = "the membership kept changing; retry";

const REPLACED: &str = "the membership was replaced meanwhile; retry";

/// How many times ending a membership looks for its row.
const RETIRE_ATTEMPTS: u32 = 6;
/// The pause after the first look that settled nothing (a concurrent
/// removal holds the row `leaving`, or there was none but the group changed
/// meanwhile); each later pause is longer by as much, 300 ms in all.
const RETIRE_BACKOFF: Duration = Duration::from_millis(20);

/// What ending a membership found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TakenBack {
    /// The row, which it ended: that row leaves no membership. (Not that
    /// no transfer under way gives the actor another, or the group: the
    /// module docs, "What this assumes".)
    Ended,
    /// No such row, and the actor did not own the group when it was looked
    /// for. Looked for whatever join wrote it, that proves they were not a
    /// member. Looked for as one join's, it does not: something else ended
    /// that row, and they may be a member by another that followed.
    Absent,
    /// The row, but it was gone by the time no transfer could delete it:
    /// what followed may be as for [`Self::Absent`].
    Lost,
    /// An active row of another role than the one to end
    /// ([`Which::Role`]), which it left alone.
    Regraded,
}

impl Groups {
    /// End a membership (the §5.7 seam), pending or active; a no-op if
    /// there is none. `409` if an ownership transfer to `actor` committed
    /// first (they own the group now, or did and may be a member by what
    /// followed), or the group or the row kept changing while this made
    /// sure of it. Success is about the row and the instant it was ended or
    /// found absent; that no transfer under way follows it is assumed (the
    /// module docs). Announces the change.
    pub(super) async fn remove_member_in_task(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<(), GroupError> {
        if self.remove(group_id, actor, Which::Any).await? {
            Ok(())
        } else {
            Err(GroupError::Conflict(KEPT_CHANGING))
        }
    }

    /// [`Self::remove_member`] for a remover whose rank was judged against
    /// `role`: `false`, and nothing ended, if the member's active row has
    /// another by now.
    pub(super) async fn remove_judged(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
    ) -> Result<bool, GroupError> {
        self.remove(group_id, actor, Which::Role(role)).await
    }

    /// End the membership meant by `which`: `false` if the actor's is
    /// another ([`TakenBack::Regraded`]). Each write that may have changed
    /// it is announced ([`Self::retire`]).
    async fn remove(
        &self,
        group_id: &str,
        actor: &Actor,
        which: Which<'_>,
    ) -> Result<bool, GroupError> {
        match self.retire(group_id, actor, which).await? {
            TakenBack::Ended | TakenBack::Absent => Ok(true),
            TakenBack::Regraded => Ok(false),
            TakenBack::Lost => match self.store.group(group_id).await? {
                Some(_) => Err(GroupError::Conflict(REPLACED)),
                // Gone, and every membership with it.
                None => Ok(true),
            },
        }
    }

    /// End the membership join `join_id` wrote for `actor`, pending or
    /// active, as [`Self::remove_member_in_task`] does (announcing the change), but
    /// never a row another join wrote. Only [`TakenBack::Ended`] says that
    /// the join's row, even one whose activation had an unknown outcome,
    /// leaves no membership; the others and an error leave that unknown.
    pub(super) async fn take_back_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<TakenBack, GroupError> {
        self.retire(group_id, actor, Which::Join(join_id)).await
    }

    /// Steps 1 to 3 for `actor`'s row, if it is the one meant by `which`.
    /// An activation may land between the two guarded writes, so it looks
    /// again until neither found the row and it is gone (the module docs
    /// say how that is known), pausing in between. Each retiring write is
    /// announced at once unless it is known to have missed: even a failed
    /// one may have committed, and a spurious announcement costs only a
    /// re-check. A retired row that was pending was no membership, but is
    /// announced all the same: an activation's outcome may be unknown.
    async fn retire(
        &self,
        group_id: &str,
        actor: &Actor,
        which: Which<'_>,
    ) -> Result<TakenBack, GroupError> {
        for attempt in 1..=RETIRE_ATTEMPTS {
            let retired_at = self.now();
            for from in [status::ACTIVE, status::PENDING] {
                let guard = self.guard(group_id, vec![News::Member(actor.clone())]);
                let retired = self
                    .store
                    .retire_row(from, group_id, actor, which, retired_at)
                    .await;
                guard.settle(&retired, Option::is_none);
                if let Some(retired) = retired? {
                    return self
                        .remove_retired(group_id, actor, from, &retired, retired_at)
                        .await;
                }
            }
            let look = match which {
                Which::Role(role) => {
                    let row = self.store.member(group_id, actor).await?;
                    if row.is_some_and(|m| m.role != role) {
                        // Not a membership to judge if they own the group.
                        self.owned_by_another(group_id, actor).await?;
                        return Ok(TakenBack::Regraded);
                    }
                    // With no row of that role they may yet have another
                    // (pending, or held by another removal).
                    Which::Any
                }
                Which::Any | Which::Join(_) => which,
            };
            let before = self.store.group(group_id).await?;
            if !self.store.row_remains(group_id, actor, look).await? {
                match (before, self.store.group(group_id).await?) {
                    // Gone, and every membership with it.
                    (_, None) => return Ok(TakenBack::Absent),
                    // A transfer to them also ends with their row removed.
                    (_, Some(g)) if g.owner == *actor => {
                        return Err(GroupError::Conflict(TRANSFERRED_FIRST));
                    }
                    (Some(b), Some(g)) if b.revision == g.revision => {
                        return Ok(TakenBack::Absent);
                    }
                    // It changed hands, for all this knows, around the look.
                    _ => {}
                }
            }
            if attempt < RETIRE_ATTEMPTS {
                tokio::time::sleep(RETIRE_BACKOFF * attempt).await;
            }
        }
        Err(GroupError::Conflict(KEPT_CHANGING))
    }

    /// Steps 2 and 3, for a row `retired` at `retired_at`, until then in
    /// status `from`.
    async fn remove_retired(
        &self,
        group_id: &str,
        actor: &Actor,
        from: &'static str,
        retired: &StoredMember,
        retired_at: i64,
    ) -> Result<TakenBack, GroupError> {
        let mark = retired.transfer_id.as_deref();
        let other_owner = match mark {
            Some(_) => self.fence_transfer(group_id, actor).await,
            None => self.owned_by_another(group_id, actor).await,
        };
        if let Err(e) = other_owner {
            // That error is the answer. A row left `leaving` is no
            // membership, and the sweeper deletes it after `PENDING_TTL`.
            let undone = match from {
                status::ACTIVE => {
                    // A membership again, perhaps: told as the retiring was.
                    let guard = self.guard(group_id, vec![News::Member(actor.clone())]);
                    let restored = self
                        .store
                        .restore_member(group_id, actor, retired_at, mark)
                        .await;
                    guard.settle(&restored, |_| false);
                    restored
                }
                // Never a membership, and not to become one this way.
                _ => {
                    self.store
                        .delete_retired_member(group_id, actor, retired_at, mark)
                        .await
                }
            };
            if let Err(undo) = undone {
                tracing::warn!(group = %group_id, member = %actor, error = %undo,
                    "undoing a failed removal of a membership failed");
            }
            return Err(e);
        }
        // From here on only what transfers keep consistent (module docs) is
        // relied on.
        if !self
            .store
            .still_retired(group_id, actor, retired_at, mark)
            .await?
        {
            return Ok(TakenBack::Lost);
        }
        self.store
            .delete_retired_member(group_id, actor, retired_at, mark)
            .await?;
        Ok(TakenBack::Ended)
    }

    /// `409` if `actor` owns `group_id`.
    async fn owned_by_another(&self, group_id: &str, actor: &Actor) -> Result<(), GroupError> {
        match self.store.group(group_id).await? {
            Some(g) if g.owner == *actor => Err(GroupError::Conflict(TRANSFERRED_FIRST)),
            _ => Ok(()),
        }
    }

    /// Step 2: make sure no transfer of `group_id` that read the group
    /// before now can commit. `409` if `actor` already owns it.
    async fn fence_transfer(&self, group_id: &str, actor: &Actor) -> Result<(), GroupError> {
        for attempt in 1..=UPDATE_ATTEMPTS {
            let Some(group) = self.store.group(group_id).await? else {
                // Gone or being deleted: nothing can commit.
                return Ok(());
            };
            if group.owner == *actor {
                return Err(GroupError::Conflict(TRANSFERRED_FIRST));
            }
            let next = claims::group_key(&group.id, group.revision.saturating_add(1));
            let claimed_at = self.now();
            if !self.store.claim(&next, claimed_at).await? {
                lost_claim(attempt).await;
                continue;
            }
            if self.store.fence(&group).await?.is_some() {
                return Ok(());
            }
            // Wrote nothing: free the revision for the retry (claims.rs).
            self.store.release(&next, claimed_at).await?;
        }
        Err(GroupError::Conflict("the group kept changing; retry"))
    }
}
