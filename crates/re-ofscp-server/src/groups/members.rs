//! Memberships in rhypedb (`Membership` in `schema.rhype`), read: every
//! member of a group but its owner, who is the group's `owner` field.
//!
//! Every write of a row is in `row_write.rs` (docs/decisions/0020), but
//! `ended` (`ending.rs`) and the purge (`store.rs`). Every read here sees
//! active rows only, but [`GroupStore::member_row`], which a write reads to
//! judge and to guard on. An active row of the group's owner is no
//! membership: it is *dormant*, kept for when they hand the group on, and
//! every reader takes the owner from the group and ignores it.

use re_ofscp_types::Actor;
use serde::Deserialize;

use super::store::{GroupStore, status};
use crate::db::{DbError, Ql};

/// A membership row as rhypedb returns it.
#[derive(Deserialize)]
pub(super) struct MemberRow {
    group_id: String,
    actor: String,
    role: String,
    status: String,
    joined_at: String,
    #[serde(default)]
    display_name_override: Option<String>,
    #[serde(default)]
    transfer_id: Option<String>,
    #[serde(default)]
    join_id: Option<String>,
}

impl MemberRow {
    fn decode(self) -> Result<StoredMember, DbError> {
        let actor = Actor::parse_canonical(&self.actor)
            .map_err(|_| DbError::Decode(format!("membership of {}: bad actor", self.group_id)))?;
        Ok(StoredMember {
            group_id: self.group_id,
            actor,
            role: self.role,
            active: self.status == status::ACTIVE,
            status: self.status,
            joined_at: self.joined_at,
            display_name: self.display_name_override,
            version: self.transfer_id,
            join_id: self.join_id,
        })
    }
}

/// Where an actor is a member, and as what, as their group list shows it.
#[derive(Debug, Deserialize)]
pub(super) struct Membership {
    pub group_id: String,
    pub role: String,
    joined_at: String,
    #[serde(default)]
    updated_at: Option<String>,
}

impl Membership {
    /// When the entry last changed: `updated_at`, or `joined_at` in a row
    /// that has none.
    pub fn changed_at(&self) -> &str {
        self.updated_at.as_deref().unwrap_or(&self.joined_at)
    }
}

/// A membership, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMember {
    /// The group.
    pub group_id: String,
    /// The member (full canonical actor, security requirement 1).
    pub actor: Actor,
    /// Their role (never `owner`).
    pub role: String,
    /// Active (`true`): a membership, unless the actor owns the group.
    pub active: bool,
    /// `pending`, `active`, `leaving` or `ended` (`store.rs`'s `status`).
    pub status: String,
    /// RFC 3339 time the row was written.
    pub joined_at: String,
    /// Their group-scoped nickname (§5.7).
    pub display_name: Option<String>,
    /// The row's version, which every write of it is guarded on and
    /// replaces: the stored `transfer_id` (`row_write.rs`). `None` for a
    /// row no write of this release has touched yet.
    pub version: Option<String>,
    /// The join that wrote the row, if any: that join activates and takes
    /// back no other.
    pub join_id: Option<String>,
}

/// The membership key: one row per (group, actor).
pub(super) fn member_key(group_id: &str, actor: &Actor) -> String {
    format!("{group_id} {actor}")
}

fn decode_all(rows: Vec<rhypedb_client::Row<MemberRow>>) -> Result<Vec<StoredMember>, DbError> {
    rows.into_iter().map(|r| r.data.decode()).collect()
}

/// The first row a write returned, decoded.
pub(super) fn written(
    rows: Vec<rhypedb_client::Row<MemberRow>>,
) -> Result<Option<StoredMember>, DbError> {
    rows.into_iter().next().map(|r| r.data.decode()).transpose()
}

impl GroupStore {
    /// `actor`'s active (non-owner) membership of `group_id`, if any.
    pub async fn member(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<Option<StoredMember>, DbError> {
        Ok(self.member_row(group_id, actor).await?.filter(|m| m.active))
    }

    /// `actor`'s membership row of `group_id`, pending or active.
    pub async fn member_row(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<Option<StoredMember>, DbError> {
        let q = Ql::new("Membership.filter(.key == ")
            .str(&member_key(group_id, actor))
            .raw(")");
        Ok(decode_all(self.db.fetch::<MemberRow>(&q).await?)?
            .into_iter()
            .next())
    }

    /// Up to `limit` of `actor`'s rows, of any group and in any status:
    /// what a guest upgrade re-keys (§4.8.1).
    pub(crate) async fn rows_of(
        &self,
        actor: &Actor,
        limit: u64,
    ) -> Result<Vec<StoredMember>, DbError> {
        let q = Ql::new("Membership.filter(.actor == ")
            .str(&actor.to_string())
            .raw(").limit(")
            .uint(limit)
            .raw(")");
        decode_all(self.db.fetch::<MemberRow>(&q).await?)
    }

    /// `actor`'s role in `group_id`, if they are an active (non-owner)
    /// member.
    pub async fn role_of(&self, group_id: &str, actor: &Actor) -> Result<Option<String>, DbError> {
        Ok(self.member(group_id, actor).await?.map(|m| m.role))
    }

    /// The active memberships of `group_id`, at most `cap`, in no
    /// particular order.
    pub async fn members(&self, group_id: &str, cap: usize) -> Result<Vec<StoredMember>, DbError> {
        let q = Ql::new("Membership.filter(.group_id == ")
            .str(group_id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        decode_all(self.db.fetch::<MemberRow>(&q).await?)
    }

    /// How many membership rows `group_id` has, pending ones included (so
    /// a limit on it errs on the safe side), counting no further than
    /// `cap`. A filter on the one indexed field plus `.limit` counts only
    /// live rows (rhypedb 7b78190, docs/decisions/0014).
    pub async fn member_count(&self, group_id: &str, cap: usize) -> Result<usize, DbError> {
        let q = Ql::new("Membership.filter(.group_id == ")
            .str(group_id)
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        Ok(self.db.fetch::<serde::de::IgnoredAny>(&q).await?.len())
    }

    /// The roles of those of `actors` who are active (non-owner) members
    /// of `group_id`, in as few queries as fit (live fan-out checks every
    /// subscriber of a channel at once).
    pub async fn roles_of(
        &self,
        group_id: &str,
        actors: &[Actor],
    ) -> Result<std::collections::HashMap<Actor, String>, DbError> {
        #[derive(Deserialize)]
        struct KeyedRole {
            actor: String,
            role: String,
            status: String,
        }
        let keys: Vec<String> = actors.iter().map(|a| member_key(group_id, a)).collect();
        let rows: Vec<KeyedRole> =
            crate::db::lookup::lookup(&self.db, "Membership.filter(", ".key == ", &keys).await?;
        Ok(rows
            .into_iter()
            .filter(|r| r.status == status::ACTIVE)
            .filter_map(|r| Some((Actor::parse_canonical(&r.actor).ok()?, r.role)))
            .collect())
    }

    /// Every one of `actor`'s active memberships, however many (their groups
    /// may be active or being deleted, or owned by them): read `expected` at
    /// a time first, more only when that comes back full (`read_whole` in
    /// `store.rs`).
    pub(super) async fn all_memberships_of(
        &self,
        actor: &Actor,
        expected: usize,
    ) -> Result<Vec<Membership>, DbError> {
        super::store::read_whole(expected, |cap| self.memberships_of(actor, cap)).await
    }

    /// `actor`'s active memberships, at most `cap`.
    async fn memberships_of(&self, actor: &Actor, cap: usize) -> Result<Vec<Membership>, DbError> {
        let q = Ql::new("Membership.filter(.actor == ")
            .str(&actor.to_string())
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        let rows = self.db.fetch::<Membership>(&q).await?;
        Ok(rows.into_iter().map(|r| r.data).collect())
    }
}
