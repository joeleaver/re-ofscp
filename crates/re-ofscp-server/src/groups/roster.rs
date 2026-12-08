//! `GET /api/groups/{groupId}/members` (§5.7): the member list, paged per
//! §7.2.
//!
//! As lost-conn/ofscp#35 settles (docs/decisions/0020): the owner is
//! listed as `{user, role: "owner", joinedAt}`, the creator's being the
//! group's `createdAt` and a transfer changing no one's (default 1); the
//! order is provider-defined but stable, here
//! `(joinedAt, user)`, newest first unless `direction=forward`. A member
//! sees every member; a signed non-member of a `public` or `discoverable`
//! group sees the members whose membership visibility admits them
//! (`roster_view.rs`, default 2); anyone else is refused.

use re_ofscp_types::Actor;
use re_ofscp_types::wire::{Member, Paged};

use super::access::Standing;
use super::member_ops::{joined_unix, owner_joined_at, owner_member, row_member};
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::GroupError;
use super::paging::{self, PageQuery, SortKey};
use super::placing::{GROUP_KEPT_CHANGING, LOOKS, look_again};
use super::roster_view::{self, Listing, MembershipPrivacy};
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

impl Groups {
    /// How much of `group`'s member list someone of `standing` sees
    /// (§5.7, `roster_view.rs`). The one decision behind both the member
    /// list and who of a channel's subscribers gets `member.updated`
    /// (`ws/live.rs`), which must go to no non-member the list would not
    /// show the member to.
    pub fn member_listing(standing: &Standing, group: &StoredGroup) -> Listing {
        Listing::of(standing, group)
    }

    /// One page of the members of `group_id` (the owner included), for
    /// `actor`, with members' membership visibility judged by `privacy`
    /// where it applies (a non-member's view).
    pub async fn list_members(
        &self,
        actor: &Actor,
        group_id: &str,
        query: &QueryParams,
        privacy: &dyn MembershipPrivacy,
    ) -> Result<Paged<Member>, GroupError> {
        for attempt in 1..=LOOKS {
            if let Some(page) = self
                .look_for_members(actor, group_id, query, privacy)
                .await?
            {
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
        privacy: &dyn MembershipPrivacy,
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
        let listing = Self::member_listing(&standing, &group);
        let listed = listing != Listing::Refused;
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
        let page = match listing {
            Listing::Shown => {
                roster_view::page_shown(&scope, items, &query, &group.owner, actor, privacy).await?
            }
            Listing::Everyone | Listing::Refused => paging::page(&scope, items, &query)?,
        };
        Ok(Some(page))
    }
}
