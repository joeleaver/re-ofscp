//! Ownership transfer (§5.7: `PATCH .../members/{userRef}` with role
//! `owner`; docs/decisions/0020, "Ownership transfer"): one
//! compare-and-set of the group, prepared by row writes no reader sees as
//! a change, with nothing left to do after it.
//!
//! The owner is `Group.owner`; an owner's own row, if any, is *dormant*:
//! ignored by every reader. Handing group `g` from A to B, each round:
//!
//! - **T1** reads A's row, **before** the group: a later write of that row
//!   (T3d) is then conditional on a version read while A still owned `g`.
//! - **T2** reads the group: active and owned by A (`404`, `403`), the
//!   limits B and A would exceed (`403`). An old release's unfinished
//!   transfer is settled first.
//! - **T3** gives A the row they will hold: none is created `pending`
//!   (T3a), a dead one deleted (T3b), an unversioned one stamped (T3c), each
//!   followed by T1 again; one with a version is **written whole** (T3d):
//!   active, the former owner's role, the group's nickname and `joinedAt`
//!   for A, marked, under the version T1 read. It is written even when it
//!   already reads right: the new version stops an older stalled write.
//! - **T4** reads B's row (`404` unless active) and **marks** it under its
//!   version as read, keeping the row as written.
//! - **T5 commits**: owner B, with B's nickname and `joinedAt` from T4's
//!   row, guarded on the group being active, owned by A, at T2's revision.
//!
//! A removal or edit of B that read the mark fences the group first, so
//! T5 misses; one that read an older version misses its own write, which
//! T4 replaced. Every miss starts over from T1 ([`Rounds`]). An unknown
//! outcome of a row write is proven by its version or is `503`; of the
//! commit, always `503`: the same picture can come from another request's
//! identical transfer.

use re_ofscp_types::Actor;

use super::access::{Standing, roles};
use super::detached::News;
use super::legacy_transfer::{Form, form};
use super::member_ops::{Updated, joined_unix, owner_joined_at, owner_member, row_member};
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::{GroupError, NO_GROUP};
use super::removal::{NO_MEMBER, Rounds, unconfirmed};
use super::row_write::{FormerOwnerRow, OWN_JOIN, Wrote};
use super::store::status;
use super::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::doc::new_id;
use crate::db::had_no_effect;

const NOT_OWNER: &str = "only the owner may transfer ownership";
const TARGET_OWNS_TOO_MANY: &str = "that member owns the most groups this provider allows";
const OWNER_IN_TOO_MANY: &str =
    "you are a member of the most groups this provider allows, so you could not stay in this one";

/// The role `owner` takes on handing `group` on: always `admin`. §5.7
/// gives `guest` to a guest owner, but no guest account owns a group here:
/// a guest cannot create one, nor be handed one (`guests.rs`,
/// docs/decisions/0031). T3d's only source of that role. It is also the
/// role §5.7 gives an extra owner (lost-conn/ofscp#59, Q97: `guest` only
/// for one this provider's records show to be or have been its own guest
/// account, `admin` for everyone else); here no membership can hold
/// `owner`, so there are none to demote (docs/decisions/0026).
fn former_owner_role(_group: &StoredGroup, _owner: &Actor) -> &'static str {
    roles::ADMIN
}

/// Whether `row`, the one T4 marks, may be handed the group: today, an
/// active membership. Judged on the row it marks, so it cannot be stale at
/// the commit; a change of the answer must be a row write.
fn may_receive_ownership(row: &StoredMember) -> bool {
    row.active
}

/// What T3 did.
enum Prepared {
    /// A's row is written whole, as returned.
    Row(Box<StoredMember>),
    /// Something was done to it: T1 again.
    Again,
}

impl Groups {
    /// Hand `group` from its owner `actor` to member `target`. Answers the
    /// new owner, then the former owner (now an `admin`); handing the group
    /// to its owner changes nothing.
    pub(super) async fn transfer_ownership(
        &self,
        actor: &Actor,
        standing: &Standing,
        group: &StoredGroup,
        target: &Actor,
    ) -> Result<Vec<Updated>, GroupError> {
        if *standing != Standing::Owner {
            return Err(GroupError::Forbidden(NOT_OWNER));
        }
        if target == actor {
            return Ok(vec![Updated {
                member: owner_member(group)?,
                changed: false,
            }]);
        }
        // Step 2: no guest account may be handed the group (§4.8, §5.7).
        self.guest_keeps_guest_role(target, roles::OWNER).await?;
        let gid = &group.id;
        let mut rounds = Rounds::new();
        loop {
            // T1, then T2.
            let own = self.store.member_row(gid, actor).await?;
            let group = self
                .store
                .group(gid)
                .await?
                .ok_or(GroupError::NotFound(NO_GROUP))?;
            if group.owner != *actor {
                return Err(GroupError::Forbidden(NOT_OWNER));
            }
            if self.settle(&group).await? {
                rounds.spend()?;
                continue;
            }
            self.check_transfer_limits(&group, target).await?;
            // T3.
            let former = match self.prepare_former_owner(&group, own).await? {
                Prepared::Row(row) => row,
                Prepared::Again => {
                    rounds.spend()?;
                    continue;
                }
            };
            // T4.
            let Some(to) = self.mark_target(gid, target, &mut rounds).await? else {
                rounds.spend()?;
                continue;
            };
            // T5.
            let guard = self.guard(
                gid,
                vec![News::Member(actor.clone()), News::Member(target.clone())],
            );
            let committed = self
                .store
                .commit_transfer(&group, target, &to, joined_unix(&to)?, self.now())
                .await;
            guard.settle(&committed, Option::is_none);
            match committed? {
                Some(handed) => {
                    return Ok(vec![
                        Updated {
                            member: owner_member(&handed)?,
                            changed: true,
                        },
                        Updated {
                            member: row_member(&former)?,
                            changed: true,
                        },
                    ]);
                }
                None => rounds.spend()?,
            }
        }
    }

    /// The limits a transfer of `group` to `target` must respect (`403`):
    /// `target` gains an owned group, and the owner gains a membership.
    /// Checked before the commit; a group create or a join by the same
    /// actor racing it recounts after its own write and backs out.
    async fn check_transfer_limits(
        &self,
        group: &StoredGroup,
        target: &Actor,
    ) -> Result<(), GroupError> {
        let cap = MAX_GROUPS_PER_OWNER;
        if self.store.owned_count(target, cap + 1).await? >= cap {
            return Err(GroupError::Forbidden(TARGET_OWNS_TOO_MANY));
        }
        // `group` itself is not counted: its owner's row is no membership.
        if self.membership_count(&group.owner).await? >= MAX_MEMBERSHIPS_PER_ACTOR {
            return Err(GroupError::Forbidden(OWNER_IN_TOO_MANY));
        }
        Ok(())
    }

    /// T3 for the owner of `group`, whose row T1 read as `own`.
    async fn prepare_former_owner(
        &self,
        group: &StoredGroup,
        own: Option<StoredMember>,
    ) -> Result<Prepared, GroupError> {
        let owner = &group.owner;
        let Some(own) = own else {
            // T3a: pending, so no membership until T3d makes it active.
            let join_id = new_id(OWN_JOIN)?;
            let role = former_owner_role(group, owner);
            self.store
                .create_pending(&group.id, owner, role, &join_id, true, self.now())
                .await?;
            return Ok(Prepared::Again);
        };
        if own.status == status::LEAVING {
            // T3b. Not proven if lost: `503`.
            return match self.store.delete_leaving(&group.id, owner).await {
                Ok(()) => Ok(Prepared::Again),
                Err(e) if had_no_effect(&e) => Ok(Prepared::Again),
                Err(e) => Err(e.into()),
            };
        }
        if own.status == status::ENDED {
            // Only a deleting group's: T2 cannot have read it active.
            return Err(GroupError::NotFound(NO_GROUP));
        }
        if form(own.version.as_deref()) == Form::Unversioned {
            // T3c.
            self.store.stamp(&own).await?;
            return Ok(Prepared::Again);
        }
        // T3d.
        let join_id = new_id(OWN_JOIN)?;
        let row = FormerOwnerRow {
            role: former_owner_role(group, owner),
            nickname: group.owner_display_name.as_deref(),
            joined_at: owner_joined_at(group)?,
            join_id: &join_id,
        };
        Ok(
            match self
                .store
                .rewrite_former_owner(&own, &row, self.now())
                .await?
            {
                Wrote::Row(written) => Prepared::Row(written),
                Wrote::Missed => Prepared::Again,
            },
        )
    }

    /// T4: `target`'s active row of `group_id`, marked: as written, or
    /// `None` when the mark missed (T1 again). `404` unless they have an
    /// active row that may receive ownership. An unversioned row is stamped
    /// and read again first.
    async fn mark_target(
        &self,
        group_id: &str,
        target: &Actor,
        rounds: &mut Rounds,
    ) -> Result<Option<StoredMember>, GroupError> {
        loop {
            let row = self
                .store
                .member_row(group_id, target)
                .await?
                .filter(may_receive_ownership)
                .ok_or(GroupError::NotFound(NO_MEMBER))?;
            if form(row.version.as_deref()) == Form::Unversioned {
                rounds.spend()?;
                self.store.stamp(&row).await?;
                continue;
            }
            return match self.store.mark(&row).await? {
                Wrote::Row(marked) if may_receive_ownership(&marked) => Ok(Some(*marked)),
                // Proven by a re-read, but no longer one to hand the group
                // to: never committed on.
                Wrote::Row(_) => Err(unconfirmed("the new owner's membership changed")),
                Wrote::Missed => Ok(None),
            };
        }
    }
}
