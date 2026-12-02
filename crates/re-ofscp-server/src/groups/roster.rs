//! `GET /api/groups/{groupId}/members` (§5.7): the member list, paged per
//! §7.2.
//!
//! As lost-conn/ofscp#35 settles (docs/decisions/0020): the owner is
//! listed as `{user, role: "owner", joinedAt}`, the creator's being the
//! group's `createdAt` and a transfer changing no one's (default 1); the
//! order is provider-defined but stable, here
//! `(joinedAt, user)`, newest first unless `direction=forward`; and only
//! members may read the list, whatever the tier, each seeing every member
//! (default 2).

use re_ofscp_types::Actor;
use re_ofscp_types::wire::{Member, Paged};

use super::access::Standing;
use super::member_ops::{joined_unix, owner_joined_at, owner_member, row_member};
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::GroupError;
use super::paging::{self, PageQuery, SortKey};
use super::placing::{GROUP_KEPT_CHANGING, LOOKS, look_again};
use super::{Groups, MAX_MEMBERS_PER_GROUP};
use crate::query::QueryParams;

const MEMBERS_ONLY: &str = "only members may list this group's members";

/// The owner's place in the member list.
fn owner_key(group: &StoredGroup) -> Result<SortKey, GroupError> {
    Ok(SortKey {
        at: owner_joined_at(group)?,
        id: group.owner.to_string(),
    })
}

/// A membership row's place in the member list.
fn row_key(m: &StoredMember) -> Result<SortKey, GroupError> {
    Ok(SortKey {
        at: joined_unix(m)?,
        id: m.actor.to_string(),
    })
}

/// Whether a signed non-member may list the members of a group. Never, for
/// now (default 2 of docs/decisions/0020): §5.7 lets a provider expose
/// the list of a public group, and this is the seam that would.
fn outsiders_may_list(_group: &StoredGroup) -> bool {
    false
}

impl Groups {
    /// Whether the members of `group` are listed to someone of `standing`
    /// (§5.7). The one decision behind both the member list and who of a
    /// channel's subscribers gets `member.updated` (`ws/live.rs`), which
    /// must go to no non-member the list would not show the member to. The
    /// list shows every member or none, so it needs only the viewer.
    pub fn may_list_members(standing: &Standing, group: &StoredGroup) -> bool {
        standing.is_member() || outsiders_may_list(group)
    }

    /// One page of the members of `group_id` (the owner included), for
    /// `actor`.
    pub async fn list_members(
        &self,
        actor: &Actor,
        group_id: &str,
        query: &QueryParams,
    ) -> Result<Paged<Member>, GroupError> {
        for attempt in 1..=LOOKS {
            if let Some(page) = self.look_for_members(actor, group_id, query).await? {
                return Ok(page);
            }
            look_again(attempt).await;
        }
        Err(GroupError::Conflict(GROUP_KEPT_CHANGING))
    }

    /// [`Self::list_members`] once: `None` if the group changed meanwhile,
    /// so that the owner it was read with may be another's by the time the
    /// rows were.
    async fn look_for_members(
        &self,
        actor: &Actor,
        group_id: &str,
        query: &QueryParams,
    ) -> Result<Option<Paged<Member>>, GroupError> {
        let group = self.live_group(group_id).await?;
        // The parameters are checked after the `404` (§2.5).
        let query = PageQuery::from_query(query)?;
        let standing = if group.owner == *actor {
            Standing::Owner
        } else {
            let role = self.store.role_of(&group.id, actor).await?;
            role.map_or(Standing::Outsider, Standing::Member)
        };
        let listed = Self::may_list_members(&standing, &group);
        let rows = if listed {
            let most = MAX_MEMBERS_PER_GROUP + 2;
            self.store.members(&group.id, most).await?
        } else {
            Vec::new()
        };
        // Who may list them, and whom there is to list.
        if !self.unmoved(&group).await? {
            return Ok(None);
        }
        if !listed {
            return Err(GroupError::Forbidden(MEMBERS_ONLY));
        }
        let mut items = Vec::with_capacity(rows.len() + 1);
        items.push((owner_key(&group)?, owner_member(&group)?));
        // A row left for the owner by a transfer is not a membership.
        for m in rows.iter().filter(|m| m.actor != group.owner) {
            items.push((row_key(m)?, row_member(m)?));
        }
        let scope = format!("members {}", group.id);
        Ok(Some(paging::page(&scope, items, &query)?))
    }
}
