//! Re-keying group records (§4.8.1, §5.7): ownership, memberships, join
//! requests, and invites made or used.

use futures_util::future::BoxFuture;

use super::rekey::{BATCH, Keyed, Rekey, RekeyStep, actor_suffix, move_keyed};
use crate::db::{DbError, Ql, Rekeyed};
use crate::groups::StoredMember;
use crate::groups::access::roles;
use crate::groups::store::status as member_status;

/// `Group.owner` and `Group.transfer_from`, through the group store's own
/// writes of them (`owner_store.rs`, decision 0020), each a compare-and-set
/// on the group's revision that moves it, so a transfer that read the
/// group before cannot commit over the re-key.
///
/// No guest owns a group on this provider (a guest cannot create one nor
/// be handed one, docs/decisions/0031), so this finds nothing here. It is
/// kept so the rule holds for any data that says otherwise: a claim moves
/// the ownership to the new account, and a merge brings it to the target
/// (§4.8.1, *Merging a guest owner*): if the target is a member, its
/// `joinedAt` and nickname become the owner's, and its membership row stays
/// dormant, as every owner's row does (`groups/members.rs`), so the group
/// still has exactly one owner.
pub struct Ownership;

impl RekeyStep for Ownership {
    fn tables(&self) -> &'static [&'static str] {
        &["Group"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            owners(r).await?;
            transfers_from(r).await
        })
    }
}

/// Every group the guest owns passes to the target. A group that changed
/// meanwhile is read again.
async fn owners(r: &Rekey<'_>) -> Result<(), DbError> {
    let groups = &r.state.groups;
    loop {
        let owned = groups.store.owned_any_status(&r.guest, BATCH).await?;
        if owned.is_empty() {
            return Ok(());
        }
        for g in owned {
            let row = if r.merging() {
                groups.store.member_row(&g.id, &r.target).await?
            } else {
                None
            };
            if groups
                .store
                .rekey_owner(&g, &r.target, row.as_ref())
                .await?
                .is_none()
            {
                continue;
            }
            groups.membership_moved(&g.id, &r.guest, &r.target);
            if row.is_some() {
                // A member who became the owner: `member.updated` for it
                // alone (§5.7).
                groups.announce_owner(&g.id, &r.target).await;
            }
        }
    }
}

/// The old release's unfinished transfers from the guest name the target.
async fn transfers_from(r: &Rekey<'_>) -> Result<(), DbError> {
    let store = &r.state.groups.store;
    loop {
        let found = store.transferred_from(&r.guest, BATCH).await?;
        if found.is_empty() {
            return Ok(());
        }
        for g in found {
            store.rekey_transfer_from(&g, &r.target).await?;
        }
    }
}

/// `Membership`, through the group store's own row writes (`row_write.rs`,
/// decision 0020), each under the row's version as read. The role is kept
/// (a guest's is `guest`; a claim or merge is not a role change, §4.8),
/// except that a guest holding role `owner` without being the group's
/// owner is demoted to `guest` (§5.7). In a merge the target's membership
/// wins, and in a group the target owns the guest's membership ends.
pub struct Memberships;

impl RekeyStep for Memberships {
    fn tables(&self) -> &'static [&'static str] {
        &["Membership"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(memberships(r))
    }
}

/// What becomes of the guest's membership row when the target already has
/// a row in the same group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clash {
    /// The guest's row is dropped: the target's active membership wins, or
    /// the guest's row is no membership itself, or the group is being
    /// deleted (`ended`).
    TargetWins,
    /// The target's row is dead (`leaving`): it is deleted, as the next
    /// write of a member deletes it (docs/decisions/0020), and the guest's
    /// active membership moves in its place.
    ReplaceDead,
    /// The target's row is another join still being recorded (`pending`):
    /// the guest's active membership must not be lost to a join that may
    /// yet be taken back, so the step waits for that join to settle (it
    /// fails, and the upgrade is resumed later).
    Wait,
}

/// The rule for a clash between the guest's row (`guest`'s status) and the
/// target's (`target`'s status).
fn clash(guest: &str, target: &str) -> Clash {
    if guest != member_status::ACTIVE {
        return Clash::TargetWins;
    }
    match target {
        member_status::LEAVING => Clash::ReplaceDead,
        member_status::PENDING => Clash::Wait,
        _ => Clash::TargetWins,
    }
}

async fn memberships(r: &Rekey<'_>) -> Result<(), DbError> {
    let groups = &r.state.groups;
    let to = r.to();
    loop {
        let rows = groups.store.rows_of(&r.guest, BATCH).await?;
        if rows.is_empty() {
            return Ok(());
        }
        for m in rows {
            let owned = Ql::new("Group.filter(.group_id == ")
                .str(&m.group_id)
                .raw(" && .owner == ")
                .str(&to)
                .raw(")");
            if r.merging()
                && !r
                    .db()
                    .fetch::<serde::de::IgnoredAny>(&owned)
                    .await?
                    .is_empty()
            {
                groups.store.delete_row(&m).await?;
            } else {
                let role = if m.role == roles::OWNER {
                    roles::GUEST
                } else {
                    m.role.as_str()
                };
                match groups.store.rekey_row(&m, &r.target, role).await? {
                    Rekeyed::Moved(_) => {}
                    Rekeyed::Taken => resolve_clash(r, &m).await?,
                    // Read again on the next pass.
                    Rekeyed::Changed => continue,
                }
            }
            groups.membership_moved(&m.group_id, &r.guest, &r.target);
        }
    }
}

/// The target holds a row in the group of the guest's row `m`: apply
/// [`clash`]. A row that changed meanwhile is met again on the step's next
/// read.
async fn resolve_clash(r: &Rekey<'_>, m: &StoredMember) -> Result<(), DbError> {
    let store = &r.state.groups.store;
    // Gone meanwhile: the guest's row moves on the next read.
    let Some(theirs) = store.member_row(&m.group_id, &r.target).await? else {
        return Ok(());
    };
    match clash(&m.status, &theirs.status) {
        Clash::TargetWins => store.delete_row(m).await,
        Clash::ReplaceDead => store.delete_leaving(&m.group_id, &r.target).await,
        Clash::Wait => Err(DbError::Contended(format!(
            "membership of {} in {}: a join of the target is still being recorded",
            r.target, m.group_id
        ))),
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

#[cfg(test)]
mod tests {
    use super::{Clash, clash, member_status as st};

    #[test]
    fn the_targets_row_wins_a_clash_only_when_it_is_a_membership() {
        assert_eq!(clash(st::ACTIVE, st::ACTIVE), Clash::TargetWins);
        assert_eq!(clash(st::ACTIVE, st::ENDED), Clash::TargetWins);
        assert_eq!(clash(st::ACTIVE, st::LEAVING), Clash::ReplaceDead);
        assert_eq!(clash(st::ACTIVE, st::PENDING), Clash::Wait);
        for target in [st::ACTIVE, st::PENDING, st::LEAVING, st::ENDED] {
            for guest in [st::PENDING, st::LEAVING, st::ENDED] {
                assert_eq!(clash(guest, target), Clash::TargetWins, "{guest} {target}");
            }
        }
    }
}
