//! Ending a membership (the §5.7 seam behind leave and kick), safe against
//! an ownership transfer to the same member running at the same time
//! (docs/decisions/0020, "Leaving during a transfer").
//!
//! A transfer to member B marks B's row, reads the group, checks B's row is
//! still active, and commits with a compare-and-set on the revision it read
//! (`transfer.rs`). Removing B therefore goes:
//!
//! 1. **Retire** B's row: one guarded write makes it `leaving`, which is no
//!    longer a membership, and answers the row as it was at that instant.
//!    From here on no transfer can mark B nor pass its check.
//! 2. If the row carried a transfer's mark, **fence** the group: move it to
//!    its next revision under that revision's claim, guarded on the owner.
//!    A transfer that passed its check read an older revision, so it can no
//!    longer commit. If one committed first, B owns the group: the row is
//!    made active again (the transfer's finisher removes it) and the
//!    answer is `409`.
//!    It may also have committed, and B handed the group back, before the
//!    fence read it: the transfer's finisher then deleted the retired row,
//!    and B is a member by the row the handing back wrote. So the fence is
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
//! A row without a mark at step 1 cannot be the target of a transfer that
//! still commits: any transfer that checked it had marked it first.

use std::time::Duration;

use re_ofscp_types::Actor;

use super::Groups;
use super::claims;
use super::members::StoredMember;
use super::ops::{GroupError, UPDATE_ATTEMPTS, lost_claim};
use super::store::status;

const TRANSFERRED_FIRST: &str = "an ownership transfer to this member completed first";

const REPLACED: &str = "the membership was replaced meanwhile; retry";

/// How many times ending a membership looks for its row.
const RETIRE_ATTEMPTS: u32 = 6;
/// The pause after the first look that found the row but could not take it
/// (a concurrent removal holds it `leaving`); each later pause is longer by
/// as much, 300 ms in all.
const RETIRE_BACKOFF: Duration = Duration::from_millis(20);

/// What ending a membership found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TakenBack {
    /// The row, which it ended: that row leaves no membership.
    Ended,
    /// No such row. Something else ended it, and the actor may be a member
    /// by what followed: an ownership transfer to them deletes their row,
    /// and handing the group on writes them another.
    Absent,
    /// The row, but it was gone by the time no transfer could take it:
    /// what followed may be as for [`Self::Absent`].
    Lost,
}

impl Groups {
    /// End a membership (the §5.7 seam), pending or active; a no-op if
    /// there is none. `409` if an ownership transfer to `actor` committed
    /// first (they own the group now, or did and may be a member by what
    /// followed), or the group or the row kept changing while this made
    /// sure of it. Announces the change.
    pub async fn remove_member(&self, group_id: &str, actor: &Actor) -> Result<(), GroupError> {
        let removed = self.retire_and_remove(group_id, actor).await;
        // Once, whatever happened: even a failed write may have committed,
        // and a spurious announcement costs only a re-check.
        self.member_changed(group_id, actor);
        removed
    }

    /// [`Self::remove_member`], unannounced.
    async fn retire_and_remove(&self, group_id: &str, actor: &Actor) -> Result<(), GroupError> {
        match self.retire(group_id, actor, None).await? {
            TakenBack::Ended | TakenBack::Absent => Ok(()),
            TakenBack::Lost => match self.store.group(group_id).await? {
                Some(_) => Err(GroupError::Conflict(REPLACED)),
                // Gone, and every membership with it.
                None => Ok(()),
            },
        }
    }

    /// End the membership join `join_id` wrote for `actor`, pending or
    /// active, as [`Self::remove_member`] does (announcing the change), but
    /// never a row another join wrote. Only [`TakenBack::Ended`] says that
    /// the join, even one whose activation had an unknown outcome, leaves
    /// no membership; the others and an error leave that unknown.
    pub(super) async fn take_back_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<TakenBack, GroupError> {
        let taken = self.retire(group_id, actor, Some(join_id)).await;
        self.member_changed(group_id, actor);
        taken
    }

    /// Steps 1 to 3 for `actor`'s row, given a `join` only the one it wrote.
    /// An activation may land between the two guarded writes, so it looks
    /// again until neither found the row and it is gone, pausing while
    /// something else holds it.
    async fn retire(
        &self,
        group_id: &str,
        actor: &Actor,
        join: Option<&str>,
    ) -> Result<TakenBack, GroupError> {
        for attempt in 1..=RETIRE_ATTEMPTS {
            let retired_at = self.now();
            if let Some(retired) = self
                .store
                .retire_row(status::ACTIVE, group_id, actor, join, retired_at)
                .await?
            {
                return self
                    .remove_retired(group_id, actor, &retired, retired_at)
                    .await;
            }
            // Still pending, it was never a membership nor a transfer's
            // target.
            if self
                .store
                .retire_row(status::PENDING, group_id, actor, join, retired_at)
                .await?
                .is_some()
            {
                self.store
                    .delete_retired_member(group_id, actor, retired_at)
                    .await?;
                return Ok(TakenBack::Ended);
            }
            if !self.store.row_remains(group_id, actor, join).await? {
                // A transfer to them also ends with their row removed.
                return match self.store.group(group_id).await? {
                    Some(g) if g.owner == *actor => Err(GroupError::Conflict(TRANSFERRED_FIRST)),
                    _ => Ok(TakenBack::Absent),
                };
            }
            if attempt < RETIRE_ATTEMPTS {
                tokio::time::sleep(RETIRE_BACKOFF * attempt).await;
            }
        }
        Err(GroupError::Conflict("the membership kept changing; retry"))
    }

    /// Steps 2 and 3, for a row `retired` at `retired_at`.
    async fn remove_retired(
        &self,
        group_id: &str,
        actor: &Actor,
        retired: &StoredMember,
        retired_at: i64,
    ) -> Result<TakenBack, GroupError> {
        if let Some(transfer_id) = &retired.transfer_id {
            if let Err(e) = self.fence_transfer(group_id, actor).await {
                // The fence's error is the answer. A row left `leaving` is
                // no membership, and the sweeper deletes it after
                // `PENDING_TTL`.
                if let Err(restore) = self.store.restore_member(group_id, actor, retired_at).await {
                    tracing::warn!(group = %group_id, member = %actor, error = %restore,
                        "putting back a membership after a failed removal failed");
                }
                return Err(e);
            }
            // Fenced, so from here on no transfer's finisher deletes it.
            if !self
                .store
                .still_retired(group_id, actor, retired_at, transfer_id)
                .await?
            {
                return Ok(TakenBack::Lost);
            }
        }
        self.store
            .delete_retired_member(group_id, actor, retired_at)
            .await?;
        Ok(TakenBack::Ended)
    }

    /// Step 2: make sure no transfer of `group_id` to `actor` prepared
    /// before now can commit. `409` if one already has.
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
