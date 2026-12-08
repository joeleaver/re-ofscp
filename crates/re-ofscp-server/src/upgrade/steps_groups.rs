//! Re-keying group records (§4.8.1, §5.7): ownership, memberships, join
//! requests, and invites made or used.

use futures_util::future::BoxFuture;
use serde::Deserialize;

use super::rekey::{BATCH, Keyed, Rekey, RekeyStep, actor_suffix, move_keyed};
use crate::db::{DbError, Ql};
use crate::groups::access::roles;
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
                        r.db().write_one_object(&one().raw(").delete()")).await?;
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
