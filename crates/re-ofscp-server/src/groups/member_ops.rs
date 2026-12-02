//! Membership seams and reads (§5.7): re-roling a member, the members as
//! `Member` objects, and the counts the limits use. Joins are in
//! `join_flow.rs`, every other member edit in `removal.rs`; the endpoints
//! build on these (`member_edits.rs`, `joining.rs`, `transfer.rs`,
//! `roster.rs`).
//!
//! The owner is `Group.owner`, never a membership row (decision 0014). An
//! owner's own row is dormant, ignored by every read here
//! (docs/decisions/0020).

use std::collections::HashSet;

use re_ofscp_types::Actor;
use re_ofscp_types::wire::Member;

use super::access::roles;
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::{GroupError, NO_GROUP, member_role};
use super::removal::{Edit, Edited, Mode, Rounds, Seen, Verdict};
use super::row_write::Change;
use super::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERS_PER_GROUP, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::DbError;
use crate::timefmt;

pub(super) const NO_MEMBER: &str = "no such member";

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

impl Groups {
    /// Active group `group_id` (`404` otherwise), as read. Reading it
    /// writes nothing: an old release's unfinished transfer is settled only
    /// by the writers that meet it, and the sweeper (`legacy_transfer.rs`).
    pub(super) async fn live_group(&self, group_id: &str) -> Result<StoredGroup, GroupError> {
        self.store
            .group(group_id)
            .await?
            .ok_or(GroupError::NotFound(NO_GROUP))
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

    /// Change `actor`'s role in `group_id` to `role` (a member edit with no
    /// caller to judge, `removal.rs`): the row as written, or as it was if
    /// it has that role already; `None` if they have no active row. The
    /// role `owner` is refused, as for [`Self::add_member`]. Runs in a
    /// change's task (`detached.rs`).
    pub(super) async fn write_role(
        &self,
        group_id: &str,
        actor: &Actor,
        role: &str,
    ) -> Result<Option<StoredMember>, GroupError> {
        member_role(role)?;
        let edit = Edit {
            group_id,
            target: actor,
            caller: None,
            mode: Mode::Member,
        };
        let edited = self
            .edit_member(edit, &mut Rounds::new(), |_, _, seen| match seen {
                Seen::Owner => Ok(Verdict::Owner),
                Seen::Row(m) if m.role == role => Ok(Verdict::Keep),
                Seen::Row(_) => Ok(Verdict::Write(Change::Role(role))),
                Seen::Absent => Ok(Verdict::Keep),
            })
            .await;
        match edited {
            Ok(Edited::Wrote(row) | Edited::Kept(row)) => Ok(Some(row)),
            Ok(Edited::Owner(_)) | Err(GroupError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
