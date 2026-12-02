//! What the release before this protocol (v25/v26) can have left behind,
//! and how it is read (docs/decisions/0020, "Rows the old release left").
//! Deletable once that release is past rolling back to and every row has
//! been stamped.
//!
//! - **Row versions.** `Membership.transfer_id` is the row's version
//!   (`row_write.rs`). The old release left it null (unversioned) or set to
//!   its own transfer id `xfr_…`, which counts as a version as it stands and
//!   as *marked*: a transfer to or from that member may be prepared. Taking
//!   `xfr_` for unmarked would let a removal skip the fence that stops such
//!   a transfer.
//! - **Unfinished transfers.** The old release committed a transfer with
//!   `transfer_from` and `transfer_id` set on the group and finished it
//!   later. Here it is *settled*: one compare-and-set of the group, on its
//!   revision and that id, that takes the owner's nickname from the new
//!   owner's row if the row bears that id, clears both fields and moves the
//!   revision. The row stays, dormant. Nothing sets those fields again.

use super::Groups;
use super::detached::News;
use super::model::StoredGroup;
use super::ops::GroupError;

/// The form of the version a row carries (its `transfer_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    /// None yet: the old release's row. It is stamped before any other
    /// write.
    Unversioned,
    /// A version no transfer marked (`u:…`).
    Unmarked,
    /// A version a transfer to or from this member may have marked
    /// (`m:…`, or the old release's `xfr_…`).
    Marked,
}

/// The prefix of a version this release writes unmarked.
pub(super) const UNMARKED: &str = "u:";
/// The prefix of a version this release writes marked.
pub(super) const MARKED: &str = "m:";

/// How `version` (a row's `transfer_id`) is read. Anything but `u:…` and
/// null is taken as marked: the old release's `xfr_…`, and any value of no
/// known form, which costs at most a fence.
pub(super) fn form(version: Option<&str>) -> Form {
    match version {
        None => Form::Unversioned,
        Some(v) if v.starts_with(UNMARKED) => Form::Unmarked,
        Some(_) => Form::Marked,
    }
}

impl Groups {
    /// Settle the unfinished transfer `group` (as read) records, if any.
    /// `Ok(true)` if there was one: the write hit or missed, and either way
    /// the caller starts over from a fresh read. An unknown outcome is
    /// `503` (nothing proves it), announced to both parties.
    pub(super) async fn settle(&self, group: &StoredGroup) -> Result<bool, GroupError> {
        let Some(transfer) = &group.transfer else {
            return Ok(false);
        };
        let row = self.store.member_row(&group.id, &group.owner).await?;
        // The nickname the new owner set on their old row after the commit
        // read it: only a row still bearing that transfer's id holds it.
        let carried = row
            .filter(|r| r.version.as_deref() == Some(transfer.id.as_str()))
            .map(|r| r.display_name);
        let guard = self.guard(
            &group.id,
            vec![
                News::Member(transfer.from.clone()),
                News::Member(group.owner.clone()),
            ],
        );
        let settled = self
            .store
            .settle_transfer(group, &transfer.id, carried.as_ref().map(Option::as_deref))
            .await;
        guard.settle(&settled, Option::is_none);
        settled?;
        Ok(true)
    }

    /// Settle every unfinished transfer the old release left (the
    /// sweeper's step). A failure is logged and left for the next pass.
    pub(super) async fn settle_transfers(&self) -> Result<usize, GroupError> {
        let mut settled = 0;
        for group in self.store.unfinished_transfers().await? {
            match self.settle(&group).await {
                Ok(_) => settled += 1,
                Err(e) => {
                    tracing::warn!(group = %group.id, error = %e, "settling an old ownership transfer failed");
                }
            }
        }
        Ok(settled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_read_by_form() {
        assert_eq!(form(None), Form::Unversioned);
        assert_eq!(form(Some("u:1-2-3")), Form::Unmarked);
        assert_eq!(form(Some("m:1-2-3")), Form::Marked);
        // The old release's mark is a mark.
        assert_eq!(form(Some("xfr_abc")), Form::Marked);
        // So is anything else: it costs a fence, never a missed one.
        assert_eq!(form(Some("")), Form::Marked);
        assert_eq!(form(Some("U:1")), Form::Marked);
    }
}
