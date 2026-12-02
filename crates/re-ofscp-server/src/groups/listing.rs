//! The caller's own entries in their group list (spec §5.7, *My groups*;
//! docs/decisions/0018): every group hosted here that they own or are an
//! active member of, with their current role and when the entry last
//! changed. Pointers to remote groups live in `crate::my_groups`.
//!
//! `updatedAt` reads `Membership.updated_at` (written on a role change) and
//! `Group.owner_since` (written on an ownership transfer). Both columns are
//! optional: where one is absent the entry dates from `joined_at` or the
//! group's `created_at`.

use re_ofscp_types::Actor;
use serde::Deserialize;

use super::access::{Standing, roles};
use super::store::{GroupStore, status};
use super::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::{DbError, Ql};

/// One entry of the caller's hosted group list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedEntry {
    /// The group's local id.
    pub group_id: String,
    /// `owner`, or the membership's role.
    pub role: String,
    /// RFC 3339 time the entry last changed.
    pub updated_at: String,
}

/// Why the hosted list could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ListingError {
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The actor holds more memberships than [`MAX_MEMBERSHIPS_PER_ACTOR`]
    /// (`Groups::add_member` refuses the join that would do it).
    #[error("{0} holds more memberships than this provider allows")]
    TooMany(Actor),
    /// The actor owns more groups than [`MAX_GROUPS_PER_OWNER`]
    /// (`Groups::create_group` refuses the create that would do it).
    #[error("{0} owns more groups than this provider allows")]
    TooManyOwned(Actor),
}

#[derive(Deserialize)]
struct MembershipRow {
    role: String,
    joined_at: String,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(Deserialize)]
struct OwnerRow {
    group_id: String,
    owner: String,
    status: String,
    created_at: String,
    #[serde(default)]
    owner_since: Option<String>,
}

impl OwnerRow {
    fn owner_entry(self) -> HostedEntry {
        HostedEntry {
            updated_at: self.owner_since.unwrap_or(self.created_at),
            group_id: self.group_id,
            role: roles::OWNER.to_owned(),
        }
    }
}

/// A group row, whatever its status: who owns it and whether it is live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupOwner {
    /// The owner.
    pub owner: Actor,
    /// Whether the group is active (not being deleted).
    pub active: bool,
}

impl GroupStore {
    /// `actor`'s active membership of `group_id`: role and change time.
    async fn membership_row(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<Option<(String, String)>, DbError> {
        let q = Ql::new("Membership.filter(.group_id == ")
            .str(group_id)
            .raw(" && .actor == ")
            .str(&actor.to_string())
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(")");
        Ok(self
            .db
            .fetch::<MembershipRow>(&q)
            .await?
            .into_iter()
            .next()
            .map(|r| {
                let at = r.data.updated_at.unwrap_or(r.data.joined_at);
                (r.data.role, at)
            }))
    }

    /// The row of group `group_id`, if it is active.
    async fn active_owner_row(&self, group_id: &str) -> Result<Option<OwnerRow>, DbError> {
        let q = Ql::new("Group.filter(.group_id == ")
            .str(group_id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(")");
        let rows = self.db.fetch::<OwnerRow>(&q).await?;
        Ok(rows.into_iter().next().map(|r| r.data))
    }

    /// The row of group `group_id` in any status, if it still exists.
    pub async fn group_owner(&self, group_id: &str) -> Result<Option<GroupOwner>, DbError> {
        let q = Ql::new("Group.filter(.group_id == ").str(group_id).raw(")");
        let Some(row) = self.db.fetch::<OwnerRow>(&q).await?.into_iter().next() else {
            return Ok(None);
        };
        let owner = Actor::parse_canonical(&row.data.owner)
            .map_err(|_| DbError::Decode(format!("group {group_id}: bad owner")))?;
        Ok(Some(GroupOwner {
            owner,
            active: row.data.status == status::ACTIVE,
        }))
    }
}

impl Groups {
    /// Every active group hosted here that `actor` owns or is an active
    /// member of, by group id. Fails with [`ListingError::TooMany`] or
    /// [`ListingError::TooManyOwned`] rather than leave a group out. The
    /// limits are `Groups::add_member`'s and `Groups::create_group`'s: a row
    /// of theirs in a group they own is not a membership.
    pub async fn hosted_entries(&self, actor: &Actor) -> Result<Vec<HostedEntry>, ListingError> {
        let belonging = self.belonging_rows(actor).await?;
        if belonging.owned > MAX_GROUPS_PER_OWNER {
            return Err(ListingError::TooManyOwned(actor.clone()));
        }
        if belonging.memberships > MAX_MEMBERSHIPS_PER_ACTOR {
            return Err(ListingError::TooMany(actor.clone()));
        }
        Ok(belonging
            .groups
            .into_iter()
            .map(|(group_id, g)| HostedEntry {
                group_id,
                role: match g.standing {
                    Standing::Member(role) => role,
                    _ => roles::OWNER.to_owned(),
                },
                updated_at: g.changed_at,
            })
            .collect())
    }

    /// `actor`'s entry for the hosted group `group_id` as it is now: `None`
    /// when the group is gone or being deleted, or they do not belong to it.
    pub async fn hosted_entry(
        &self,
        actor: &Actor,
        group_id: &str,
    ) -> Result<Option<HostedEntry>, DbError> {
        let Some(group) = self.store.active_owner_row(group_id).await? else {
            return Ok(None);
        };
        if group.owner == actor.to_string() {
            return Ok(Some(group.owner_entry()));
        }
        if let Some((role, updated_at)) = self.store.membership_row(group_id, actor).await? {
            return Ok(Some(HostedEntry {
                group_id: group_id.to_owned(),
                role,
                updated_at,
            }));
        }
        // No active row, yet they may own the group by now: read it afresh
        // rather than answer something that was never so. This release keeps
        // a new owner's row (dormant), but the old release's transfers
        // deleted it (docs/decisions/0020, "Rows the old release left").
        Ok(self
            .store
            .active_owner_row(group_id)
            .await?
            .filter(|g| g.owner == actor.to_string())
            .map(OwnerRow::owner_entry))
    }
}
