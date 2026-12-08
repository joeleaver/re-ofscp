//! Writing a group's own row: creating it, and each edit's next revision.
//!
//! `avatar` is named in a create only when one is set, and in an edit only
//! when the next value differs from the stored one (`null` clears it), so
//! that other writes still apply to a database whose schema predates the
//! column. An edit that leaves the avatar alone still clears a stored value
//! this provider does not return (not a canonical `https` URL), since its
//! next value starts from the returned one (`model::patch_group`; §5.5
//! *Setting a group's avatar* SHOULD).

use re_ofscp_types::Actor;

use super::{GroupRow, GroupStore, decode_updated, status};
use crate::db::doc::{json, new_id};
use crate::db::{DbError, Ql};
use crate::groups::model::{GroupFields, StoredGroup};

impl GroupStore {
    /// Create an active group owned by `owner`. One statement: the group
    /// exists, with its owner, or it does not.
    pub async fn create_group(
        &self,
        owner: &Actor,
        fields: &GroupFields,
        now: i64,
    ) -> Result<StoredGroup, DbError> {
        // A random 128-bit id colliding is astronomically unlikely; @unique
        // makes it harmless and one retry covers it.
        for _ in 0..2 {
            let id = new_id("grp_")?;
            if let Some(group) = self.create_group_as(&id, owner, fields, now).await? {
                return Ok(group);
            }
        }
        Err(DbError::Query(
            "could not allocate a unique group id".to_owned(),
        ))
    }

    /// [`Self::create_group`] with the id `group_id` (`grp_…`, from
    /// `new_id`), chosen by the caller so that it can name the group before
    /// it exists (an avatar's claim, `avatar.rs`). `None` if a group already
    /// has that id: nothing was written.
    pub async fn create_group_as(
        &self,
        group_id: &str,
        owner: &Actor,
        fields: &GroupFields,
        now: i64,
    ) -> Result<Option<StoredGroup>, DbError> {
        let q = Ql::new("Group.create({ group_id: ")
            .str(group_id)
            .raw(", owner: ")
            .actor(&owner.to_string())
            .raw(", name: ")
            .str(&fields.name)
            .raw(", tier: ")
            .str(fields.tier.as_str())
            .raw(", join_policy: ")
            .str(fields.join_policy.as_str())
            .raw(", status: ")
            .str(status::ACTIVE)
            .raw(", revision: 0, doc: ")
            .str(&json(&fields.doc)?)
            .raw(", created_at: ")
            .unix_seconds(now)
            .raw(", updated_at: ")
            .unix_seconds(now);
        let q = with_avatar(q, fields.avatar.as_deref(), false)
            // Explicit, so that a transfer can guard on it
            // (`owner_store.rs`).
            .raw(", owner_display_name: null })");
        match self.db.write_one::<GroupRow>(&q).await {
            Ok(row) => row.data.decode().map(Some),
            Err(DbError::Conflict(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Write `fields` to `group` as its next revision. The caller must
    /// hold that revision's claim (claims.rs): the filter on the old
    /// revision is compare-and-set per object (rhypedb #59), so it refuses a
    /// stale read even if a claim was taken over.
    /// `None` when the revision moved on or the group is gone or being
    /// deleted.
    pub async fn update_group(
        &self,
        group: &StoredGroup,
        fields: &GroupFields,
        now: i64,
    ) -> Result<Option<StoredGroup>, DbError> {
        let q = Ql::new("Group.filter(.group_id == ")
            .str(&group.id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(" && .revision == ")
            .int(group.revision)
            .raw(").update({ name: ")
            .str(&fields.name)
            .raw(", tier: ")
            .str(fields.tier.as_str())
            .raw(", join_policy: ")
            .str(fields.join_policy.as_str())
            .raw(", revision: ")
            .int(group.revision.saturating_add(1))
            .raw(", doc: ")
            .str(&json(&fields.doc)?)
            .raw(", updated_at: ")
            .unix_seconds(now);
        let q = match fields.changes_avatar(group) {
            true => with_avatar(q, fields.avatar.as_deref(), true),
            false => q,
        };
        let q = q.raw(" })");
        decode_updated(self.guarded_write(&q).await?, GroupRow::decode)
    }
}

/// Append `, avatar: …` to a group write when it matters: when one is set,
/// or when `clearing` the stored one.
fn with_avatar(q: Ql, avatar: Option<&str>, clearing: bool) -> Ql {
    match avatar {
        Some(url) => q.raw(", avatar: ").str(url),
        None if clearing => q.raw(", avatar: null"),
        None => q,
    }
}
