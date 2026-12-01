//! A join's own membership row in rhypedb. Every join writes its row under
//! an id of its own, and activates and takes back only the row carrying it:
//! another join of the same actor may have replaced the row since (it
//! expired or was removed), and that membership is not this join's to touch
//! (docs/decisions/0020).

use re_ofscp_types::Actor;

use super::members::{MemberRow, StoredMember, member_key, written};
use super::store::{GroupStore, status};
use crate::db::{DbError, Ql};

/// The open filter (no closing parenthesis) for the row join `join_id`
/// wrote for `actor` in `group_id`, whatever its status.
fn join_row(group_id: &str, actor: &Actor, join_id: &str) -> Ql {
    Ql::new("Membership.filter(.key == ")
        .str(&member_key(group_id, actor))
        .raw(" && .join_id == ")
        .str(join_id)
}

impl GroupStore {
    /// Make the pending membership join `join_id` wrote count. `false` if
    /// it is gone (expired, removed, or its group was purged) or already
    /// active.
    pub(super) async fn activate_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<bool, DbError> {
        let q = join_row(group_id, actor, join_id)
            .raw(" && .status == ")
            .str(status::PENDING)
            .raw(").update({ status: ")
            .str(status::ACTIVE)
            .raw(" })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Delete the membership join `join_id` wrote if it is still pending,
    /// so never one that anyone was told of. Answers whether it did.
    pub(super) async fn delete_pending_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<bool, DbError> {
        let q = join_row(group_id, actor, join_id)
            .raw(" && .status == ")
            .str(status::PENDING)
            .raw(").delete()");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// [`Self::retire_member`], only if join `join_id` wrote the row.
    pub(super) async fn retire_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
        now: i64,
    ) -> Result<Option<StoredMember>, DbError> {
        let q = join_row(group_id, actor, join_id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(").update({ status: ")
            .str(status::LEAVING)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(" })");
        written(self.db.write_one_object_as::<MemberRow>(&q).await?)
    }

    /// Whether the row join `join_id` wrote still exists. An `ended` one (a
    /// deleting group's) does not count.
    pub(super) async fn join_remains(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<bool, DbError> {
        let q = join_row(group_id, actor, join_id)
            .raw(" && .status != ")
            .str(status::ENDED)
            .raw(")");
        Ok(!self.db.fetch::<serde::de::IgnoredAny>(&q).await?.is_empty())
    }
}
