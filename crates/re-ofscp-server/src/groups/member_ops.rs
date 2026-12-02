//! Membership seams and reads (§5.7): adding, re-roling and removing a
//! member, the members as `Member` objects, and settling a committed but unfinished
//! ownership transfer, which the endpoints' operations do first. They build
//! on these (`member_edits.rs`, `joining.rs`, `transfer.rs`, `roster.rs`).
//!
//! The owner is `Group.owner`, never a membership row (decision 0014). A
//! row an interrupted transfer leaves for the owner is ignored by every
//! read here (docs/decisions/0020).

use std::collections::HashSet;
use std::future::Future;
use std::time::Instant;

use re_ofscp_types::Actor;
use re_ofscp_types::wire::Member;
use tokio::sync::OwnedSemaphorePermit;

use super::access::roles;
use super::admission::Admission;
use super::detached::{News, known_miss};
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::{ACTIVATE_WITHIN, GroupError, NO_GROUP, SLOW_WRITE, member_role};
use super::removal::TakenBack;
use super::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERS_PER_GROUP, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::DbError;
use crate::db::doc::new_id;
use crate::timefmt;

pub(super) const NO_MEMBER: &str = "no such member";
const GROUP_FULL: &str = "this group has the most members this provider allows";
const MEMBER_OF_TOO_MANY: &str = "you are a member of the most groups this provider allows";

/// How many times a membership change re-reads a group whose transfer it
/// had to finish first.
const SETTLE_ATTEMPTS: usize = 3;

/// A membership change, and whether it changed what `member.updated`
/// carries (§5.7: a role or a nickname).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Updated {
    /// The member as they are now.
    pub member: Member,
    /// Whether their role or nickname changed.
    pub changed: bool,
}

/// The owner's `joinedAt`: the group's creation time for its creator, and
/// for an owner handed the group, the `joinedAt` of their membership. A
/// transfer changes no one's `joinedAt` (default 1 of
/// docs/decisions/0020; lost-conn/ofscp#35).
pub(super) fn owner_joined_at(group: &StoredGroup) -> Result<i64, DbError> {
    if let Some(at) = group.owner_joined_at {
        return Ok(at);
    }
    timefmt::unix(&group.created_at)
        .ok_or_else(|| DbError::Decode(format!("group {}: bad created_at", group.id)))
}

/// The owner as a `Member` (§5.7): role `owner`, nickname from the group.
pub(super) fn owner_member(group: &StoredGroup) -> Result<Member, DbError> {
    Ok(Member {
        user: group.owner.clone(),
        role: roles::OWNER.to_owned(),
        display_name_override: group.owner_display_name.clone(),
        joined_at: timefmt::timestamp(owner_joined_at(group)?),
    })
}

/// When a membership row was written (unix seconds).
pub(super) fn joined_unix(m: &StoredMember) -> Result<i64, DbError> {
    timefmt::unix(&m.joined_at)
        .ok_or_else(|| DbError::Decode(format!("membership of {}: bad joined_at", m.group_id)))
}

/// A membership row as a `Member` (§5.7).
pub(super) fn row_member(m: &StoredMember) -> Result<Member, DbError> {
    Ok(Member {
        user: m.actor.clone(),
        role: m.role.clone(),
        display_name_override: m.display_name.clone(),
        joined_at: timefmt::timestamp(joined_unix(m)?),
    })
}

/// A join whose membership row is written and pending.
#[derive(Debug)]
pub(super) struct PendingJoin {
    /// The id its row carries (`join_store.rs`).
    pub(super) id: String,
    /// When its write began.
    pub(super) started: Instant,
}

impl PendingJoin {
    /// A join about to write its row.
    pub(super) fn begin() -> Result<Self, DbError> {
        Ok(Self {
            started: Instant::now(),
            id: new_id("join_")?,
        })
    }
}

/// Why a join failed, and what that leaves.
#[derive(Debug)]
pub(super) enum Unjoined {
    /// The join left no membership. After a take-back this is as far as
    /// `removal.rs` can tell (its "What this assumes").
    Out(GroupError),
    /// It may have left one: a take-back failed or found the join's row
    /// already gone, or the last step of a join that held failed.
    Unknown(GroupError),
}

impl From<Unjoined> for GroupError {
    fn from(failed: Unjoined) -> Self {
        match failed {
            Unjoined::Out(e) | Unjoined::Unknown(e) => e,
        }
    }
}

impl Groups {
    /// Active group `group_id` (`404` otherwise), with any committed but
    /// unfinished ownership transfer finished first, so a membership change
    /// starts from a group whose last transfer is finished. One not
    /// yet committed is not waited for (0020).
    pub(super) async fn settled_group(&self, group_id: &str) -> Result<StoredGroup, GroupError> {
        for _ in 0..SETTLE_ATTEMPTS {
            let group = self
                .store
                .group(group_id)
                .await?
                .ok_or(GroupError::NotFound(NO_GROUP))?;
            if group.transfer.is_none() {
                return Ok(group);
            }
            self.finish_transfer(&group).await?;
        }
        Err(GroupError::Conflict(
            "the group's ownership kept changing; retry",
        ))
    }

    /// `actor` as a member of `group` (the owner included), if they are
    /// one.
    pub(super) async fn member_of(
        &self,
        group: &StoredGroup,
        actor: &Actor,
    ) -> Result<Option<Member>, GroupError> {
        if group.owner == *actor {
            return Ok(Some(owner_member(group)?));
        }
        match self.store.member(&group.id, actor).await? {
            Some(m) => Ok(Some(row_member(&m)?)),
            None => Ok(None),
        }
    }

    /// Record `actor` as a member of `group_id` with `role` (the §5.7
    /// seam). `Ok(false)` if they already belong to the group (the owner
    /// included). The role `owner` is refused: ownership is the group's
    /// `owner` field, never a membership. A group holding
    /// [`MAX_MEMBERS_PER_GROUP`] members refuses more, and an actor already
    /// in [`MAX_MEMBERSHIPS_PER_ACTOR`] groups may join no more (both
    /// `403`). Announces the change once the row may be active, on every
    /// exit from then on, errors included ([`Self::settle_join`]), even if
    /// this future is dropped meanwhile ([`Self::finish_join`]).
    pub async fn add_member(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
    ) -> Result<bool, GroupError> {
        Ok(self
            .join_member(group_id, actor, role, now, Admission::Unconditional)
            .await?)
    }

    /// [`Self::add_member`] by `admission`, which must still hold once the
    /// row is written and again once it is active: if it does not, the join
    /// is taken back and answers why (`admission.rs`). A failure says
    /// whether the join may have left a membership.
    pub(super) async fn join_member(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
        admission: Admission,
    ) -> Result<bool, Unjoined> {
        let permit = self.begin_join().map_err(Unjoined::Out)?;
        self.join_permitted(group_id, actor, role, now, admission, Some(permit))
            .await
    }

    /// [`Self::join_member`] once it may run. It keeps `permit` until it
    /// has ended; with none, its caller holds one.
    pub(super) async fn join_permitted(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
        admission: Admission,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<bool, Unjoined> {
        // Nothing this leaves is active, whatever it answers.
        let prepared = self
            .prepare_join(group_id, actor, role, now, &admission)
            .await
            .map_err(Unjoined::Out)?;
        match prepared {
            Some(join) => {
                self.finish_join(group_id, actor, join, admission, permit)
                    .await
            }
            None => Ok(false),
        }
    }

    /// [`Self::join_member`] up to its activation: the pending join, or
    /// `None` if `actor` already belongs to the group.
    async fn prepare_join(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
        admission: &Admission,
    ) -> Result<Option<PendingJoin>, GroupError> {
        member_role(role)?;
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        if group.owner == *actor {
            return Ok(None);
        }
        if self.member_count(&group).await? >= MAX_MEMBERS_PER_GROUP {
            // A member is a member, full or not.
            return match self.store.member(group_id, actor).await? {
                Some(_) => Ok(None),
                None => Err(GroupError::Forbidden(GROUP_FULL)),
            };
        }
        if self.store.member(group_id, actor).await?.is_some() {
            return Ok(None);
        }
        if self.membership_count(actor).await? >= MAX_MEMBERSHIPS_PER_ACTOR {
            return Err(GroupError::Forbidden(MEMBER_OF_TOO_MANY));
        }
        let Some(join) = self
            .write_pending_member(group_id, actor, role, None, MAX_MEMBERS_PER_GROUP, now)
            .await?
        else {
            return Ok(None);
        };
        // Refused here, the row is taken back before it was ever active. So
        // is one written for someone who became the owner, with no row of
        // their own left, since the group was read above. A transfer to them
        // needs an active row of theirs, which there cannot be beside this
        // one, so none begins from here on.
        let refused = match self.settled_group(group_id).await {
            Ok(now) if now.owner == *actor => Ok(None),
            Ok(now) => match self.admits(&now, admission).await {
                Ok(()) => return Ok(Some(join)),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        self.store
            .delete_pending_join(group_id, actor, &join.id)
            .await?;
        refused
    }

    /// Activate `actor`'s pending membership of `group_id`, then settle the
    /// join ([`Self::settle_join`]), in a task of its own, spawned before
    /// this returns: a request dropped meanwhile (the client went away)
    /// cannot stop a membership that may be active from being announced,
    /// counted and, if need be, taken back. A shutdown waits for it
    /// ([`Groups::flush`]). The returned future answers the task's result.
    pub(super) fn finish_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join: PendingJoin,
        admission: Admission,
        permit: Option<OwnedSemaphorePermit>,
    ) -> impl Future<Output = Result<bool, Unjoined>> + Send + 'static {
        let this = self.clone();
        let (group_id, actor) = (group_id.to_owned(), actor.clone());
        let task = self.tasks.spawn(async move {
            // Held until the task ends, whoever still waits for it.
            let _permit = permit;
            this.in_time(&group_id, &actor, &join)
                .await
                .map_err(Unjoined::Out)?;
            let guard = this.guard(&group_id, vec![News::Member(actor.clone())]);
            let answer = this.store.activate_join(&group_id, &actor, &join.id).await;
            // Known to have activated nothing, nor ever to (it found no
            // pending row, or failed with no effect, `db::had_no_effect`):
            // nothing to announce, and nothing to settle.
            if known_miss(&answer, |active| !active) {
                guard.disarm();
                return Err(Unjoined::Out(this.not_activated(&group_id).await));
            }
            // Active, or may be: announced, and settled as if it were.
            drop(guard);
            let activated = answer.map(drop).map_err(GroupError::from);
            this.settle_join(&group_id, &actor, &join.id, &admission, activated)
                .await
        });
        async move {
            match task.await {
                Ok(settled) => settled,
                // The task panicked or the runtime is shutting down: the
                // join's state is unknown (its guard announced it).
                Err(e) => Err(Unjoined::Unknown(GroupError::Unknown(DbError::Query(
                    format!("settling a join failed: {e}"),
                )))),
            }
        }
    }

    /// The rest of [`Self::add_member`] once its row may be active: the
    /// activation succeeded, or failed in a way that may have committed,
    /// and was announced either way ([`Self::finish_join`]'s guard), so
    /// group lists and live subscriptions never miss a membership that may
    /// exist (decision 0018). A join that cannot be confirmed (the activation or the
    /// recount failed), that took the actor past
    /// [`MAX_MEMBERSHIPS_PER_ACTOR`], or whose `admission` no longer holds,
    /// is taken back, which announces again. A pending request of theirs is
    /// then kept.
    pub(super) async fn settle_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
        admission: &Admission,
        activated: Result<(), GroupError>,
    ) -> Result<bool, Unjoined> {
        // Counted again once active, as for owned groups: of concurrent
        // joins past the limit, each finds the excess and takes itself back.
        let confirmed = match activated {
            Ok(()) => match self.membership_count(actor).await {
                Ok(n) if n > MAX_MEMBERSHIPS_PER_ACTOR => {
                    Err(GroupError::Forbidden(MEMBER_OF_TOO_MANY))
                }
                // And what it was admitted by, as of now.
                Ok(_) => self.still_admits(group_id, admission).await,
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        if let Err(e) = confirmed {
            // A take-back that fails leaves the join's state unknown: its
            // error is the answer then.
            let taken = self
                .take_back_join(group_id, actor, join_id)
                .await
                .map_err(Unjoined::Unknown)?;
            return Err(match taken {
                TakenBack::Ended => Unjoined::Out(e),
                TakenBack::Absent | TakenBack::Lost | TakenBack::Regraded => Unjoined::Unknown(e),
            });
        }
        // A member has nothing left to ask for. They are one even if this
        // fails.
        self.store
            .delete_request_of(group_id, actor)
            .await
            .map_err(|e| Unjoined::Unknown(e.into()))?;
        Ok(true)
    }

    /// How many groups `actor` is a member of, counted up to one past
    /// [`MAX_MEMBERSHIPS_PER_ACTOR`]. A row of theirs in a group they own is
    /// not a membership and does not count. The owned groups are read after
    /// the rows, so a group they were handed meanwhile is known for theirs;
    /// every one is read, as are all the rows, so that no such row passes
    /// for a membership or hides one.
    pub(super) async fn membership_count(&self, actor: &Actor) -> Result<usize, GroupError> {
        let expected = MAX_MEMBERSHIPS_PER_ACTOR + MAX_GROUPS_PER_OWNER + 1;
        let rows = self.store.all_memberships_of(actor, expected).await?;
        let owned: HashSet<String> = self
            .store
            .all_owned_groups(actor)
            .await?
            .into_iter()
            .map(|g| g.id)
            .collect();
        Ok(rows
            .iter()
            .filter(|m| !owned.contains(&m.group_id))
            .take(MAX_MEMBERSHIPS_PER_ACTOR + 1)
            .count())
    }

    /// Write and confirm a membership row, as for channels: pending, then
    /// active once the group is known to be still active, so it never
    /// outlives its group. `Ok(false)` if an active one exists; `409` for a
    /// pending one (another add in flight, or a dead writer's row awaiting
    /// expiry, which is not a membership). Does not announce. Counts the
    /// rows again after writing, and takes this one back if that finds more
    /// than `limit` (normally [`MAX_MEMBERS_PER_GROUP`]).
    pub(super) async fn write_member(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        display_name: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<bool, GroupError> {
        let Some(join) = self
            .write_pending_member(group_id, actor, role, display_name, limit, now)
            .await?
        else {
            return Ok(false);
        };
        self.in_time(group_id, actor, &join).await?;
        if !self.store.activate_join(group_id, actor, &join.id).await? {
            return Err(self.not_activated(group_id).await);
        }
        Ok(true)
    }

    /// [`Self::write_member`] up to its activation: the join, once its
    /// pending row is written and confirmed, ready to be made active.
    /// Nothing it leaves is active, so it never needs announcing.
    async fn write_pending_member(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        display_name: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<Option<PendingJoin>, GroupError> {
        // As for channels: the row's age runs from `now`.
        let join = PendingJoin::begin()?;
        if !self
            .store
            .write_pending(group_id, actor, role, display_name, now, &join.id)
            .await?
        {
            return match self.store.member(group_id, actor).await? {
                Some(_) => Ok(None),
                None => Err(GroupError::Conflict(
                    "the membership is being recorded; retry",
                )),
            };
        }
        let refused = match self.store.group(group_id).await? {
            None => Some(GroupError::NotFound(NO_GROUP)),
            Some(group) => (self.member_count(&group).await? > limit)
                .then_some(GroupError::Forbidden(GROUP_FULL)),
        };
        if let Some(e) = refused {
            self.store
                .delete_pending_join(group_id, actor, &join.id)
                .await?;
            return Err(e);
        }
        Ok(Some(join))
    }

    /// `join`'s row may still be activated: the last check before that
    /// write, after everything else that takes time. Past
    /// [`ACTIVATE_WITHIN`], the row is taken back.
    async fn in_time(
        &self,
        group_id: &str,
        actor: &Actor,
        join: &PendingJoin,
    ) -> Result<(), GroupError> {
        if join.started.elapsed() <= ACTIVATE_WITHIN {
            return Ok(());
        }
        self.store
            .delete_pending_join(group_id, actor, &join.id)
            .await?;
        Err(GroupError::Conflict(SLOW_WRITE))
    }

    /// The answer when activating a pending membership of `group_id` found
    /// no pending row (it expired, or the group was purged).
    async fn not_activated(&self, group_id: &str) -> GroupError {
        match self.store.group(group_id).await {
            Ok(None) => GroupError::NotFound(NO_GROUP),
            Ok(Some(_)) => GroupError::Conflict("the membership could not be recorded; retry"),
            Err(e) => e.into(),
        }
    }

    /// How many members `group` has besides its owner, pending rows
    /// included (so a limit errs on the safe side), counted up to one past
    /// [`MAX_MEMBERS_PER_GROUP`]. A row left for the owner (by a transfer
    /// to or from them, docs/decisions/0020) is not a membership and does
    /// not count.
    pub(super) async fn member_count(&self, group: &StoredGroup) -> Result<usize, GroupError> {
        let rows = self
            .store
            .member_count(&group.id, MAX_MEMBERS_PER_GROUP + 2)
            .await?;
        let stray = self.store.member_row(&group.id, &group.owner).await?;
        Ok(rows.saturating_sub(usize::from(stray.is_some())))
    }

    /// Change `actor`'s role in `group_id` to `role`, answering the row as
    /// written, or `None` if they have no active row. The role `owner` is
    /// refused, as for [`Self::add_member`]. Announces the change unless
    /// the write is known to have missed. Runs in a change's task
    /// (`detached.rs`).
    pub(super) async fn write_role(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
    ) -> Result<Option<StoredMember>, GroupError> {
        member_role(role)?;
        let guard = self.guard(group_id, vec![News::Member(actor.clone())]);
        let set = self.store.set_role(group_id, actor, role, self.now()).await;
        guard.settle(&set, Option::is_none);
        Ok(set?)
    }
}
