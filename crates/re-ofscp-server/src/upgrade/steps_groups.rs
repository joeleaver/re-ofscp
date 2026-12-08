//! Re-keying group records (§4.8.1, §5.7): ownership, memberships, join
//! requests, and invites made or used.

use futures_util::future::BoxFuture;
use serde::Deserialize;

use super::rekey::{BATCH, Keyed, Rekey, RekeyStep, actor_suffix, move_keyed};
use crate::db::{DbError, Ql};
use crate::groups::access::roles;
use crate::groups::store::status as member_status;
use crate::timefmt;

/// `Group.owner` and `Group.transfer_from`.
///
/// No guest owns a group on this provider (a guest cannot create one nor
/// be handed one, docs/decisions/0031), so this finds nothing here. It is
/// kept so the rule holds for any data that says otherwise: a claim moves
/// the ownership to the new account, and a merge brings it to the target
/// (§4.8.1, *Merging a guest owner*): if the target is a member, its
/// `joinedAt` and nickname become the owner's and its membership row
/// ends (the owner has none, `schema.rhype`), so the group still has
/// exactly one owner.
pub struct Ownership;

impl RekeyStep for Ownership {
    fn tables(&self) -> &'static [&'static str] {
        &["Group"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let (from, to) = (r.from(), r.to());
            if r.merging() {
                fold_owned(r).await?;
            } else {
                let q = Ql::new("Group.filter(.owner == ")
                    .str(&from)
                    .raw(").update({ owner: ")
                    .str(&to)
                    .raw(" })");
                r.db().execute(&q).await?;
            }
            let q = Ql::new("Group.filter(.transfer_from == ")
                .str(&from)
                .raw(").update({ transfer_from: ")
                .str(&to)
                .raw(" })");
            r.db().execute(&q).await
        })
    }
}

#[derive(Deserialize)]
struct GroupIdRow {
    group_id: String,
}

#[derive(Deserialize)]
struct MemberRow {
    #[serde(default)]
    joined_at: Option<String>,
    #[serde(default)]
    display_name_override: Option<String>,
}

fn member_key(group_id: &str, actor: &str) -> String {
    format!("{group_id} {actor}")
}

/// A merge: every group the guest owns passes to the target, then the
/// target's membership row of every group it owns ends, announcing its new
/// role (a resumed fold finishes there).
async fn fold_owned(r: &Rekey<'_>) -> Result<(), DbError> {
    let (from, to) = (r.from(), r.to());
    let owned_by = |who: &str| Ql::new("Group.filter(.owner == ").str(who).raw(")");
    for g in r.db().fetch::<GroupIdRow>(&owned_by(&from)).await? {
        let g = g.data.group_id;
        let row = Ql::new("Membership.filter(.key == ")
            .str(&member_key(&g, &to))
            .raw(")");
        let mut q = Ql::new("Group.filter(.group_id == ")
            .str(&g)
            .raw(" && .owner == ")
            .str(&from)
            .raw(").update({ owner: ")
            .str(&to);
        if let Some(m) = r.db().fetch::<MemberRow>(&row).await?.into_iter().next() {
            q = q.raw(", owner_display_name: ");
            q = match m.data.display_name_override.as_deref() {
                Some(d) => q.str(d),
                None => q.raw("null"),
            };
            if let Some(t) = m.data.joined_at.as_deref().and_then(timefmt::unix) {
                q = q.raw(", owner_joined_at: ").unix_seconds(t);
            }
        }
        r.db().write_one_object(&q.raw(" })")).await?;
    }
    for g in r.db().fetch::<GroupIdRow>(&owned_by(&to)).await? {
        let row = || Ql::new("Membership.filter(.key == ").str(&member_key(&g.data.group_id, &to));
        if r.db().fetch::<MemberRow>(&row().raw(")")).await?.is_empty() {
            continue;
        }
        r.db().execute(&row().raw(").delete()")).await?;
        let groups = &r.state.groups;
        groups.membership_moved(&g.data.group_id, &r.guest, &r.target);
        // A member who became the owner: `member.updated` for it alone
        // (§5.7). Sent once its row is gone, so a resumed fold that finds
        // no row does not send it again.
        groups.announce_owner(&g.data.group_id, &r.target).await;
    }
    Ok(())
}

/// `Membership`. The role is kept (a guest's is `guest`; a claim or merge
/// is not a role change, §4.8), except that a guest holding role `owner`
/// without being the group's owner is demoted to `guest` (§5.7). In a
/// merge the target's membership wins, and in a group the target owns the
/// guest's membership ends.
pub struct Memberships;

impl RekeyStep for Memberships {
    fn tables(&self) -> &'static [&'static str] {
        &["Membership"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(memberships(r))
    }
}

#[derive(Deserialize)]
struct MovingMember {
    key: String,
    group_id: String,
    role: String,
    status: String,
}

#[derive(Deserialize)]
struct StatusRow {
    status: String,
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
    let (from, to) = (r.from(), r.to());
    let read = Ql::new("Membership.filter(.actor == ")
        .str(&from)
        .raw(").limit(")
        .uint(BATCH)
        .raw(")");
    loop {
        let rows = r.db().fetch::<MovingMember>(&read).await?;
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            let m = row.data;
            let one = || {
                Ql::new("Membership.filter(.key == ")
                    .str(&m.key)
                    .raw(" && .actor == ")
                    .str(&from)
            };
            let owned = Ql::new("Group.filter(.group_id == ")
                .str(&m.group_id)
                .raw(" && .owner == ")
                .str(&to)
                .raw(")");
            if r.merging() && !r.db().fetch::<GroupIdRow>(&owned).await?.is_empty() {
                r.db().write_one_object(&one().raw(").delete()")).await?;
            } else {
                let role = if m.role == roles::OWNER {
                    roles::GUEST
                } else {
                    m.role.as_str()
                };
                let q = one()
                    .raw(").update({ key: ")
                    .str(&member_key(&m.group_id, &to))
                    .raw(", actor: ")
                    .str(&to)
                    .raw(", role: ")
                    .str(role)
                    .raw(" })");
                match r.db().write_one_object(&q).await {
                    Ok(_) => {}
                    Err(DbError::Conflict(_)) => {
                        let target_key = member_key(&m.group_id, &to);
                        resolve_clash(r, &target_key, &m, &one()).await?;
                    }
                    Err(e) => return Err(e),
                }
            }
            r.state
                .groups
                .membership_moved(&m.group_id, &r.guest, &r.target);
        }
    }
}

/// The target holds the row `target_key` in the group of the guest's row
/// `m` (found by `mine`): apply [`clash`]. A row that changed meanwhile is
/// met again on the step's next read.
async fn resolve_clash(
    r: &Rekey<'_>,
    target_key: &str,
    m: &MovingMember,
    mine: &Ql,
) -> Result<(), DbError> {
    let theirs = || Ql::new("Membership.filter(.key == ").str(target_key);
    let found = r.db().fetch::<StatusRow>(&theirs().raw(")")).await?;
    // Gone meanwhile: the guest's row moves on the next read.
    let Some(t) = found.into_iter().next() else {
        return Ok(());
    };
    match clash(&m.status, &t.data.status) {
        Clash::TargetWins => {
            r.db()
                .write_one_object(&mine.clone().raw(").delete()"))
                .await?;
        }
        Clash::ReplaceDead => {
            let dead = theirs()
                .raw(" && .status == ")
                .str(member_status::LEAVING)
                .raw(").delete()");
            r.db().write_one_object(&dead).await?;
        }
        Clash::Wait => {
            return Err(DbError::Contended(format!(
                "membership {target_key}: a join of the target is still being recorded"
            )));
        }
    }
    Ok(())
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
