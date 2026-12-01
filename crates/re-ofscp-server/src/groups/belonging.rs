//! Every group a user belongs to (spec §5.7 *My groups*, §6.1, §6.5), read
//! so that none is missing while it changes hands (docs/decisions/0020, *Who
//! belongs to what*).
//!
//! The owner is `Group.owner`, so a user's groups take several reads: those
//! they own, their membership rows, and those rows' groups. A group handed
//! to them between two of these was not theirs in the first, and need not
//! have a row in the second, so the owned groups are read again after the
//! rows, and a row's group that is theirs by the last read is their own too.
//! The other way round leaves no gap: whoever hands a group on owned it in
//! the first read. A row in a group its actor owns is never a membership.

use std::collections::{BTreeMap, HashSet};

use re_ofscp_types::Actor;

use super::access::Standing;
use super::members::Membership;
use super::model::StoredGroup;
use super::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::DbError;

/// A group someone belongs to.
pub(super) struct Belongs {
    pub group: StoredGroup,
    /// [`Standing::Owner`] or [`Standing::Member`].
    pub standing: Standing,
    /// RFC 3339 time their entry in the group list last changed.
    pub changed_at: String,
}

impl Belongs {
    fn owner(group: StoredGroup) -> Self {
        let since = group.owner_since.as_ref().unwrap_or(&group.created_at);
        Self {
            changed_at: since.clone(),
            standing: Standing::Owner,
            group,
        }
    }

    fn member(group: StoredGroup, row: &Membership) -> Self {
        Self {
            changed_at: row.changed_at().to_owned(),
            standing: Standing::Member(row.role.clone()),
            group,
        }
    }
}

/// One user's groups, with where the user stands in each.
#[derive(Default)]
pub(super) struct Belonging {
    /// Active groups, by id.
    pub groups: BTreeMap<String, Belongs>,
    /// How many active groups they own, as last read.
    pub owned: usize,
    /// How many memberships they hold, in groups being deleted included.
    pub memberships: usize,
}

impl Belonging {
    pub fn ids(&self) -> HashSet<&str> {
        self.groups.keys().map(String::as_str).collect()
    }
}

impl Groups {
    /// Every active group `actor` owns or is an active member of. No read is
    /// capped: the limits are checked around writes, and concurrent writes
    /// (two ownership transfers, say) can briefly exceed them, so a capped
    /// read could silently drop a group and, with it, a shared one.
    pub(super) async fn belonging(&self, actor: &Actor) -> Result<Belonging, DbError> {
        let before = self.store.all_owned_groups(actor).await?;
        // Every membership the limit allows, plus a row of theirs in each
        // group they may own, in one read; more only if there are more.
        let expected = MAX_MEMBERSHIPS_PER_ACTOR + MAX_GROUPS_PER_OWNER + 1;
        let rows = self.store.all_memberships_of(actor, expected).await?;
        let after = self.store.all_owned_groups(actor).await?;
        let owned = after.len();
        let mut groups: BTreeMap<String, Belongs> = before
            .into_iter()
            .chain(after)
            .map(|g| (g.id.clone(), Belongs::owner(g)))
            .collect();
        let mut rows: BTreeMap<String, Membership> = rows
            .into_iter()
            .filter(|m| !groups.contains_key(&m.group_id))
            .map(|m| (m.group_id.clone(), m))
            .collect();
        let ids: Vec<String> = rows.keys().cloned().collect();
        let mut memberships = rows.len();
        for g in self.store.active_groups(&ids).await? {
            let Some(row) = rows.remove(&g.id) else {
                continue;
            };
            let belongs = if g.owner == *actor {
                memberships -= 1;
                Belongs::owner(g)
            } else {
                Belongs::member(g, &row)
            };
            groups.insert(belongs.group.id.clone(), belongs);
        }
        Ok(Belonging {
            groups,
            owned,
            memberships,
        })
    }
}
