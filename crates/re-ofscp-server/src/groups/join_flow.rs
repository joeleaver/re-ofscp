//! A join's membership row (docs/decisions/0020, "J"), whatever admitted
//! it (`admission.rs`): an open group, an approved request, an invite, or
//! the provider's own seam.
//!
//! - **J1** reads the group and the actor's row: the owner and an active
//!   member are already in; a `pending` row is another join's (`409`); a
//!   dead (`leaving`) row is deleted.
//! - **J2** creates the row `pending` (no membership), under an id of this
//!   join's own and a fresh unmarked version. A known miss is J1 again.
//! - **J3** reads the group again and judges the admission and the limits.
//!   Refused, the join deletes its own pending row: before J4 was ever
//!   sent, only J4 could have made it a membership.
//! - **J4** makes the row active, guarded on the join's id and `pending`;
//!   sent once, in a task of its own, announced.
//! - **J5** judges again (the actor's membership count, the admission); a
//!   join that no longer holds is taken back (`removal.rs`, B).
//!
//! What a failure leaves is [`Unjoined`]: a use of a limited invite (a
//! slot) is given back only with proof that this join's row is not, and
//! can never become, a membership (`invites.rs`).

use std::future::Future;
use std::time::Instant;

use re_ofscp_types::Actor;

use super::admission::Admission;
use super::detached::{News, Permit};
use super::ops::{ACTIVATE_WITHIN, GroupError, NO_GROUP, SLOW_WRITE, member_role};
use super::removal::{Rounds, unconfirmed};
use super::row_write::Wrote;
use super::store::status;
use super::{Groups, MAX_MEMBERS_PER_GROUP, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::doc::new_id;
use crate::db::{DbError, had_no_effect};

const GROUP_FULL: &str = "this group has the most members this provider allows";
const MEMBER_OF_TOO_MANY: &str = "you are a member of the most groups this provider allows";
const BEING_RECORDED: &str = "the membership is being recorded; retry";

/// A join whose membership row is written and pending.
#[derive(Debug)]
pub(super) struct PendingJoin {
    /// The id its row carries.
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
    /// Proven to leave no membership, ever: it refused or failed before its
    /// row was created (or its create is known to have had no effect), its
    /// own delete of the pending row was acknowledged before J4 was sent,
    /// J4 is known to have written no row, or its take-back's own write is
    /// known to have ended the row.
    Out(GroupError),
    /// It may have left one, or may yet.
    Unknown(GroupError),
}

impl From<Unjoined> for GroupError {
    fn from(failed: Unjoined) -> Self {
        match failed {
            Unjoined::Out(e) | Unjoined::Unknown(e) => e,
        }
    }
}

/// `e`, which left nothing.
fn out(e: impl Into<GroupError>) -> Unjoined {
    Unjoined::Out(e.into())
}

impl Groups {
    /// Record `actor` as a member of `group_id` with `role` (the §5.7
    /// seam). `Ok(false)` if they already belong to the group (the owner
    /// included). The role `owner` is refused: ownership is the group's
    /// `owner` field, never a membership. A group holding
    /// [`MAX_MEMBERS_PER_GROUP`] members refuses more, and an actor already
    /// in [`MAX_MEMBERSHIPS_PER_ACTOR`] groups may join no more (both
    /// `403`). Announces the change once the row may be active, even if
    /// this future is dropped meanwhile ([`Self::finish_join`]).
    pub async fn add_member(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
    ) -> Result<bool, GroupError> {
        // The provider's own change: no caller's share is charged.
        Ok(self
            .join_member(group_id, actor, role, now, Admission::Unconditional, None)
            .await?)
    }

    /// [`Self::add_member`] by `admission`, which must still hold once the
    /// row is written and again once it is active. `by` is the caller whose
    /// share it counts against (`shares.rs`): the joiner for a join, the
    /// approver for an approval, nobody for the provider's own change.
    pub(super) async fn join_member(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
        admission: Admission,
        by: Option<&Actor>,
    ) -> Result<bool, Unjoined> {
        let permit = self.begin_join(by).map_err(Unjoined::Out)?;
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
        permit: Option<Permit>,
    ) -> Result<bool, Unjoined> {
        match self
            .prepare_join(group_id, actor, role, now, &admission)
            .await?
        {
            Some(join) => {
                self.finish_join(group_id, actor, join, admission, permit)
                    .await
            }
            None => Ok(false),
        }
    }

    /// J1 to J3: the pending join, or `None` if `actor` already belongs to
    /// the group.
    async fn prepare_join(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
        now: i64,
        admission: &Admission,
    ) -> Result<Option<PendingJoin>, Unjoined> {
        member_role(role).map_err(Unjoined::Out)?;
        let mut rounds = Rounds::new();
        loop {
            // J1.
            let group = self
                .store
                .group(group_id)
                .await
                .map_err(out)?
                .ok_or(Unjoined::Out(GroupError::NotFound(NO_GROUP)))?;
            if group.owner == *actor {
                return Ok(None);
            }
            let row = self.store.member_row(group_id, actor).await.map_err(out)?;
            if row.as_ref().is_some_and(|r| r.active) {
                // A member is a member, full or not.
                return Ok(None);
            }
            if self.member_count(&group).await.map_err(out)? >= MAX_MEMBERS_PER_GROUP {
                return Err(out(GroupError::Forbidden(GROUP_FULL)));
            }
            match row {
                None => {}
                Some(r) if r.status == status::LEAVING => {
                    match self.store.delete_leaving(group_id, actor).await {
                        Ok(()) => {}
                        Err(e) if had_no_effect(&e) => {}
                        // J2 was never sent: nothing of this join exists.
                        Err(e) => return Err(out(e)),
                    }
                }
                Some(_) => return Err(out(GroupError::Conflict(BEING_RECORDED))),
            }
            if self.membership_count(actor).await.map_err(out)? >= MAX_MEMBERSHIPS_PER_ACTOR {
                return Err(out(GroupError::Forbidden(MEMBER_OF_TOO_MANY)));
            }
            // J2. The row's age runs from `now`, as for channels.
            let join = PendingJoin::begin().map_err(out)?;
            match self
                .store
                .create_pending(group_id, actor, role, &join.id, false, now)
                .await
            {
                Ok(Wrote::Row(_)) => {}
                Ok(Wrote::Missed) => {
                    rounds.spend().map_err(Unjoined::Out)?;
                    continue;
                }
                Err(e) => return Err(Unjoined::Unknown(e.into())),
            }
            // J3.
            return match self.judge_pending(group_id, actor, admission).await {
                Ok(true) => Ok(Some(join)),
                Ok(false) => self
                    .withdraw(group_id, actor, &join, Ok(()))
                    .await
                    .map(|()| None),
                Err(e) => self
                    .withdraw(group_id, actor, &join, Err(e))
                    .await
                    .map(|()| None),
            };
        }
    }

    /// J3's judgement of a join whose row is pending: `Ok(false)` if the
    /// actor became the owner meanwhile (so belongs already), the refusal
    /// if the group is gone or full, or no longer admits by `admission`.
    async fn judge_pending(
        &self,
        group_id: &str,
        actor: &Actor,
        admission: &Admission,
    ) -> Result<bool, GroupError> {
        let group = self
            .store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))?;
        if group.owner == *actor {
            return Ok(false);
        }
        if self.member_count(&group).await? > MAX_MEMBERS_PER_GROUP {
            return Err(GroupError::Forbidden(GROUP_FULL));
        }
        self.admits(&group, admission).await?;
        Ok(true)
    }

    /// Delete `join`'s pending row before J4 is sent, then answer
    /// `answer`: proven to leave nothing if the delete was acknowledged (or
    /// is known to have had no effect: only J4 could activate the row);
    /// `503` if its outcome is unknown.
    async fn withdraw(
        &self,
        group_id: &str,
        actor: &Actor,
        join: &PendingJoin,
        answer: Result<(), GroupError>,
    ) -> Result<(), Unjoined> {
        match self
            .store
            .delete_pending_join(group_id, actor, &join.id)
            .await
        {
            Ok(()) => answer.map_err(Unjoined::Out),
            Err(e) if had_no_effect(&e) => answer.map_err(Unjoined::Out),
            Err(e) => Err(Unjoined::Unknown(e.into())),
        }
    }

    /// J4 and J5, in a task of its own, spawned before this returns: a
    /// request dropped meanwhile (the client went away) cannot stop a
    /// membership that may be active from being announced, counted and, if
    /// need be, taken back. A shutdown waits for it ([`Groups::flush`]).
    /// The returned future answers the task's result.
    pub(super) fn finish_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join: PendingJoin,
        admission: Admission,
        permit: Option<Permit>,
    ) -> impl Future<Output = Result<bool, Unjoined>> + Send + 'static {
        let this = self.clone();
        let (group_id, actor) = (group_id.to_owned(), actor.clone());
        let task = self.tasks.spawn(async move {
            // Held until the task ends, whoever still waits for it.
            let _permit = permit;
            if join.started.elapsed() > ACTIVATE_WITHIN {
                this.withdraw(
                    &group_id,
                    &actor,
                    &join,
                    Err(GroupError::Conflict(SLOW_WRITE)),
                )
                .await?;
            }
            let guard = this.guard(&group_id, vec![News::Member(actor.clone())]);
            let activated = this.store.activate(&group_id, &actor, &join.id).await;
            let lost = match activated {
                // Known to have activated nothing, nor ever to: nothing to
                // announce.
                Ok(Wrote::Missed) => {
                    guard.disarm();
                    return Err(Unjoined::Out(this.not_activated(&group_id).await));
                }
                Ok(Wrote::Row(_)) => {
                    drop(guard);
                    return this
                        .settle_join(&group_id, &actor, &join.id, &admission)
                        .await;
                }
                Err(e) => e,
            };
            // Announced; unproven. What may have been joined is taken back,
            // as its admission would never be judged again: `503` whatever
            // that finds.
            drop(guard);
            Err(
                match this.take_back_join(&group_id, &actor, &join.id).await {
                    Ok(()) => Unjoined::Out(lost.into()),
                    Err(_) => Unjoined::Unknown(lost.into()),
                },
            )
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

    /// J5, once the join's row is known active (and announced): judged
    /// again. A join that took the actor past [`MAX_MEMBERSHIPS_PER_ACTOR`],
    /// or whose `admission` no longer holds, or that cannot be judged, is
    /// taken back: the refusal if its take-back is known to have ended the
    /// row, `503` otherwise. A pending request of theirs is then kept.
    pub(super) async fn settle_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
        admission: &Admission,
    ) -> Result<bool, Unjoined> {
        // Counted again once active, as for owned groups: of concurrent
        // joins past the limit, each finds the excess and takes itself back.
        let confirmed = match self.membership_count(actor).await {
            Ok(n) if n > MAX_MEMBERSHIPS_PER_ACTOR => {
                Err(GroupError::Forbidden(MEMBER_OF_TOO_MANY))
            }
            Ok(_) => self.still_admits(group_id, admission).await,
            Err(e) => Err(e),
        };
        if let Err(e) = confirmed {
            return Err(match self.take_back_join(group_id, actor, join_id).await {
                Ok(()) => Unjoined::Out(e),
                Err(GroupError::Unknown(lost)) => Unjoined::Unknown(GroupError::Unknown(lost)),
                Err(_) => Unjoined::Unknown(unconfirmed("taking back a join failed")),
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

    /// The answer when J4 is known to have activated nothing (the row
    /// expired or was ended, or the group was purged).
    async fn not_activated(&self, group_id: &str) -> GroupError {
        match self.store.group(group_id).await {
            Ok(None) => GroupError::NotFound(NO_GROUP),
            Ok(Some(_)) => GroupError::Conflict("the membership could not be recorded; retry"),
            Err(e) => e.into(),
        }
    }
}
