//! The writes of a `Group` row that concern its owner (docs/decisions/0020):
//! the commit of an ownership transfer, the fence, the owner's nickname,
//! settling a transfer the old release left unfinished, and a guest
//! upgrade's handover (§4.8.1, `guest_upgrade.rs`). Nothing else changes
//! `owner` (a test greps; creating a group sets it first, in `store.rs`).
//!
//! Each is one compare-and-set of the group, guarded on its status, its
//! revision as read (and the owner, or the old transfer's id), and moves the
//! revision: the owner, the owner's nickname and `joinedAt` never change
//! without the revision moving. None takes a revision claim (`claims.rs`):
//! a transfer stalled anywhere must not hold up a removal for a lease.
//! `None` is a write known to have missed; an error, one whose outcome is
//! unknown, which nothing here can prove either way.

use re_ofscp_types::Actor;

use super::members::StoredMember;
use super::model::StoredGroup;
use super::store::{GroupRow, GroupStore, decode_updated, status};
use crate::db::{DbError, Ql, had_no_effect};

/// Unfinished transfers the sweeper reads per pass.
const TRANSFER_BATCH: u64 = 100;

/// `q` followed by `value` as a string literal, or `null` for `None`.
fn str_or_null(q: Ql, value: Option<&str>) -> Ql {
    match value {
        Some(v) => q.str(v),
        None => q.raw("null"),
    }
}

/// The update of `group` as read (active, at its revision, owned by its
/// owner as read) that moves the revision on and sets `rest` (fields, each
/// after a `", "`). An update of the one group the `@unique` id selects
/// (`Ql::update_one`), so that one storing a guest can be guarded
/// (docs/decisions/0040).
fn guarded(group: &StoredGroup, rest: Ql) -> Ql {
    Ql::update_one(
        "Group",
        Ql::new(".group_id == ")
            .str(&group.id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(" && .revision == ")
            .int(group.revision)
            .raw(" && .owner == ")
            .str(&group.owner.to_string()),
        Ql::new("revision: ")
            .int(group.revision.saturating_add(1))
            .append(&rest),
    )
}

impl GroupStore {
    /// Run a one-object group write: the group as written, `None` if it is
    /// known to have missed.
    async fn write_group(&self, q: &Ql) -> Result<Option<StoredGroup>, DbError> {
        match self.db.write_one_object(q).await {
            Ok(result) => decode_updated(result, GroupRow::decode),
            Err(e) if had_no_effect(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// **T5**, the commit: hand `group` (as read) to `to`, whose row `row`
    /// was marked by this transfer, as its next revision. The owner's
    /// nickname and `joinedAt` become the row's (lost-conn/ofscp#35), and
    /// `owner_since` (their group-list date, decision 0018) is `now`.
    pub(super) async fn commit_transfer(
        &self,
        group: &StoredGroup,
        to: &Actor,
        row: &StoredMember,
        joined_at: i64,
        now: i64,
    ) -> Result<Option<StoredGroup>, DbError> {
        let rest = Ql::new(", owner: ")
            .actor(&to.to_string())
            .raw(", owner_joined_at: ")
            .unix_seconds(joined_at)
            .raw(", owner_since: ")
            .unix_seconds(now)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(", owner_display_name: ");
        let rest = str_or_null(rest, row.display_name.as_deref());
        self.write_group(&guarded(group, rest)).await
    }

    /// **H**, a guest upgrade's handover (§4.8.1, `guest_upgrade.rs`): hand
    /// `group` (as read, owned by the guest) to `to`, as its next revision.
    /// With `row`, `to`'s active row marked by this handover, and its
    /// `joinedAt` (unix seconds), the owner's nickname and `joinedAt` become
    /// the row's, as a transfer's commit makes them; the row stays,
    /// dormant. Without, the guest's are kept: an upgrade is no transfer.
    pub(super) async fn hand_over(
        &self,
        group: &StoredGroup,
        to: &Actor,
        row: Option<(&StoredMember, i64)>,
    ) -> Result<Option<StoredGroup>, DbError> {
        let mut rest = Ql::new(", owner: ").actor(&to.to_string());
        if let Some((row, joined_at)) = row {
            rest = rest.raw(", owner_joined_at: ").unix_seconds(joined_at);
            rest = str_or_null(
                rest.raw(", owner_display_name: "),
                row.display_name.as_deref(),
            );
        }
        self.write_group(&guarded(group, rest)).await
    }

    /// Active groups with an unfinished transfer of the old release from
    /// `from` (a guest upgrade settles them, `guest_upgrade.rs`), however
    /// many: an owner's are bounded by the groups they could own.
    pub(super) async fn transfers_from(&self, from: &Actor) -> Result<Vec<StoredGroup>, DbError> {
        let q = Ql::new("Group.filter(.transfer_from == ")
            .str(&from.to_string())
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(")");
        self.db
            .fetch::<GroupRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.decode())
            .collect()
    }

    /// **W3**, the fence: move `group` (as read) to its next revision,
    /// changing nothing else, so that no transfer that read it before can
    /// commit.
    pub(super) async fn fence(&self, group: &StoredGroup) -> Result<Option<StoredGroup>, DbError> {
        self.write_group(&guarded(group, Ql::new(""))).await
    }

    /// **N**: set (or, with `None`, clear) the nickname of `group`'s owner
    /// (as read), as its next revision. Not an edit of the group's own
    /// fields, so `updatedAt` stays.
    pub async fn set_owner_display_name(
        &self,
        group: &StoredGroup,
        display_name: Option<&str>,
    ) -> Result<Option<StoredGroup>, DbError> {
        let rest = str_or_null(Ql::new(", owner_display_name: "), display_name);
        self.write_group(&guarded(group, rest)).await
    }

    /// **Settle** the old release's unfinished transfer `transfer_id` of
    /// `group` (as read): clear it and move the revision, and with
    /// `Some(nickname)` make that the owner's (`legacy_transfer.rs`).
    pub(super) async fn settle_transfer(
        &self,
        group: &StoredGroup,
        transfer_id: &str,
        nickname: Option<Option<&str>>,
    ) -> Result<Option<StoredGroup>, DbError> {
        let q = Ql::new("Group.filter(.group_id == ")
            .str(&group.id)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(" && .revision == ")
            .int(group.revision)
            .raw(" && .transfer_id == ")
            .str(transfer_id)
            .raw(").update({ revision: ")
            .int(group.revision.saturating_add(1))
            .raw(", transfer_from: null, transfer_id: null");
        let q = match nickname {
            Some(name) => str_or_null(q.raw(", owner_display_name: "), name),
            None => q,
        };
        self.write_group(&q.raw(" })")).await
    }

    /// Active groups with an unfinished transfer of the old release, a
    /// batch at a time.
    pub async fn unfinished_transfers(&self) -> Result<Vec<StoredGroup>, DbError> {
        let q = Ql::new("Group.filter(.transfer_id != null && .status == ")
            .str(status::ACTIVE)
            .raw(").limit(")
            .uint(TRANSFER_BATCH)
            .raw(")");
        self.db
            .fetch::<GroupRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.decode())
            .collect()
    }
}
