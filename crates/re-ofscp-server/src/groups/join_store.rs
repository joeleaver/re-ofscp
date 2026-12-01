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
    row_of(group_id, actor, Some(join_id))
}

/// The open filter for `actor`'s row of `group_id`, whatever its status,
/// and given a `join` only if that join wrote it.
fn row_of(group_id: &str, actor: &Actor, join: Option<&str>) -> Ql {
    let q = Ql::new("Membership.filter(.key == ").str(&member_key(group_id, actor));
    match join {
        Some(join_id) => q.raw(" && .join_id == ").str(join_id),
        None => q,
    }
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
    /// so never one that anyone was told of. (A delete does not say whether
    /// it found a row; [`Self::retire_row`] does.)
    pub(super) async fn delete_pending_join(
        &self,
        group_id: &str,
        actor: &Actor,
        join_id: &str,
    ) -> Result<(), DbError> {
        let q = join_row(group_id, actor, join_id)
            .raw(" && .status == ")
            .str(status::PENDING)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Begin removing `actor`'s membership of `group_id` at `now`, only if
    /// its row is in status `from` and, given a `join`, that join wrote it:
    /// from this write on it is `leaving`, so neither a membership nor able
    /// to become one, unless [`Self::restore_member`] puts it back. Answers
    /// the row as written, so with the transfer mark it carried at that
    /// instant, or `None` if there was no such row.
    pub(super) async fn retire_row(
        &self,
        from: &'static str,
        group_id: &str,
        actor: &Actor,
        join: Option<&str>,
        now: i64,
    ) -> Result<Option<StoredMember>, DbError> {
        let q = row_of(group_id, actor, join)
            .raw(" && .status == ")
            .str(from)
            .raw(").update({ status: ")
            .str(status::LEAVING)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(" })");
        written(self.db.write_one_object_as::<MemberRow>(&q).await?)
    }

    /// Whether `actor` still has a row in `group_id`, given a `join` only
    /// the one it wrote. An `ended` one (a deleting group's) does not count.
    pub(super) async fn row_remains(
        &self,
        group_id: &str,
        actor: &Actor,
        join: Option<&str>,
    ) -> Result<bool, DbError> {
        let q = row_of(group_id, actor, join)
            .raw(" && .status != ")
            .str(status::ENDED)
            .raw(")");
        Ok(!self.db.fetch::<serde::de::IgnoredAny>(&q).await?.is_empty())
    }
}
