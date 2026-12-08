//! Re-keying group records (§4.8.1, §5.7): ownership, memberships, join
//! requests, and invites made or used.

use futures_util::future::BoxFuture;

use super::rekey::{Keyed, Rekey, RekeyStep, actor_suffix, move_keyed};
use crate::db::{DbError, Ql};

/// `Group.owner` and `Group.transfer_from`, through the groups' own writes
/// (`groups/guest_upgrade.rs`, docs/decisions/0020 "One writer each"):
/// each handover is a compare-and-set of the group on its revision, after
/// marking the target's row, as a transfer's commit is.
///
/// No guest owns a group on this provider (a guest cannot create one nor
/// be handed one, docs/decisions/0031), so this finds nothing here. It is
/// kept so the rule holds for any data that says otherwise: a claim moves
/// the ownership to the new account, and a merge brings it to the target
/// (§4.8.1, *Merging a guest owner*): if the target is a member, its
/// `joinedAt` and nickname become the owner's, its row stays dormant (as
/// a former member's does once handed a group), and it is sent
/// `member.updated`, so the group still has exactly one owner. An old
/// release's unfinished transfer from the guest is settled rather than
/// re-keyed: settling clears `transfer_from`.
pub struct Ownership;

impl RekeyStep for Ownership {
    fn tables(&self) -> &'static [&'static str] {
        &["Group"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(r.state.groups.hand_over_guests_groups(&r.guest, &r.target))
    }
}

/// `Membership`, through the groups' own writes
/// (`groups/guest_upgrade.rs`): each row is re-keyed or deleted under its
/// version as read, after fencing its group when the row is marked. The
/// role is kept (a guest's is `guest`; a claim or merge is not a role
/// change, §4.8), except that a guest holding role `owner` without being
/// the group's owner is demoted to `guest` (§5.7). In a merge the target's
/// membership wins unless it is no live one (a `leaving` row gives way, a
/// `pending` one makes the step wait and resume), a guest row that is not
/// active is dropped, and in a group the target owns the guest's
/// membership ends.
pub struct Memberships;

impl RekeyStep for Memberships {
    fn tables(&self) -> &'static [&'static str] {
        &["Membership"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(
            r.state
                .groups
                .move_guests_memberships(&r.guest, &r.target, r.merging()),
        )
    }
}

/// `JoinRequest` (the target's own request wins), and who made or used an
/// invite (`GroupInvite.created_by`, `GroupInviteUse.actor`), which are
/// history and move as they are.
pub struct GroupRecords;

const JOIN_REQUESTS: Keyed = Keyed {
    list: "JoinRequest.filter(.actor == ",
    by_key: "JoinRequest.filter(.key == ",
    set_actor: "actor: ",
    and_actor: " && .actor == ",
    rekey: actor_suffix,
};

impl RekeyStep for GroupRecords {
    fn tables(&self) -> &'static [&'static str] {
        &["JoinRequest", "GroupInvite", "GroupInviteUse"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let (from, to) = (r.from(), r.to());
            move_keyed(r.db(), &JOIN_REQUESTS, &from, &to).await?;
            let q = Ql::new("GroupInvite.filter(.created_by == ")
                .str(&from)
                .raw(").update({ created_by: ")
                .str(&to)
                .raw(" })");
            r.db().execute(&q).await?;
            let q = Ql::new("GroupInviteUse.filter(.actor == ")
                .str(&from)
                .raw(").update({ actor: ")
                .str(&to)
                .raw(" })");
            r.db().execute(&q).await
        })
    }
}
