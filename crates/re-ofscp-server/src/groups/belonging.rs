//! Every group a user belongs to (spec §5.7 *My groups*, §6.1, §6.5), read
//! so that none is missing while it changes hands, and none lingers that
//! they lost (docs/decisions/0020, *Who belongs to what*).
//!
//! The owner is `Group.owner`, so a user's groups take several reads: those
//! they own, their membership rows, and those rows' groups. A group handed
//! to them between two of these was not theirs in the first, and need not
//! have a row in the second, so the owned groups are read again after the
//! rows, and a row's group that is theirs by the last read is their own too.
//!
//! The other way round, a group they owned before the rows and not after has
//! been handed on or deleted. The rows read in between may be too old to
//! tell which: handed on, they have a row unless they have been removed. So
//! the rows, and what they own, are read once more. Only what they own after
//! the rows counts as theirs. A row in a group its actor owns is never a
//! membership.

use std::collections::{BTreeMap, HashSet};

use re_ofscp_types::Actor;

use super::access::Standing;
use super::members::Membership;
use super::model::StoredGroup;
use super::store::GroupRow;
use super::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use crate::db::DbError;

/// How often the owned groups and the rows are read in all while a group
/// the actor owned is theirs no more by the next read.
const ROUNDS: usize = 5;

/// When an owner's entry last changed: when they were handed the group, or
/// made it.
fn since(owner_since: Option<&String>, created_at: &str) -> String {
    owner_since.map_or(created_at, String::as_str).to_owned()
}

/// A group someone belongs to.
pub(super) struct Belongs {
    /// Or why its row could not be decoded.
    pub group: Result<StoredGroup, DbError>,
    /// [`Standing::Owner`] or [`Standing::Member`].
    pub standing: Standing,
    /// RFC 3339 time their entry in the group list last changed.
    pub changed_at: String,
}

impl Belongs {
    fn owner_row(row: GroupRow) -> Self {
        Self {
            changed_at: since(row.owner_since.as_ref(), &row.created_at),
            standing: Standing::Owner,
            group: row.decode(),
        }
    }

    fn owner(group: StoredGroup) -> Self {
        Self {
            changed_at: since(group.owner_since.as_ref(), &group.created_at),
            standing: Standing::Owner,
            group: Ok(group),
        }
    }

    fn member(group: StoredGroup, row: &Membership) -> Self {
        Self {
            changed_at: row.changed_at().to_owned(),
            standing: Standing::Member(row.role.clone()),
            group: Ok(group),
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
    /// [`Self::belonging_rows`], failing if any of the groups cannot be
    /// decoded: whether it is shared, or may be shown, is then not known.
    pub(super) async fn belonging(&self, actor: &Actor) -> Result<Belonging, DbError> {
        let belonging = self.belonging_rows(actor).await?;
        for g in belonging.groups.values() {
            if let Err(e) = &g.group {
                return Err(e.clone());
            }
        }
        Ok(belonging)
    }

    /// Every active group `actor` owns or is an active member of. No read is
    /// capped: the limits are checked around writes, and concurrent writes
    /// (two ownership transfers, say) can briefly exceed them, so a capped
    /// read could silently drop a group and, with it, a shared one. Fails,
    /// rather than leave a group out or show one they lost, if they lose
    /// another at every round.
    pub(super) async fn belonging_rows(&self, actor: &Actor) -> Result<Belonging, DbError> {
        // Every membership the limit allows, plus a row of theirs in each
        // group they may own, in one read; more only if there are more.
        let expected = MAX_MEMBERSHIPS_PER_ACTOR + MAX_GROUPS_PER_OWNER + 1;
        let mut before = self.store.all_owned_rows(actor).await?;
        for _ in 0..ROUNDS {
            let rows = self.store.all_memberships_of(actor, expected).await?;
            let after = self.store.all_owned_rows(actor).await?;
            let kept: HashSet<&str> = after.iter().map(|g| g.group_id.as_str()).collect();
            if before.iter().all(|g| kept.contains(g.group_id.as_str())) {
                return self.belonging_by(actor, after, rows).await;
            }
            before = after;
        }
        Err(DbError::Contended(format!(
            "{actor} kept losing groups while theirs were read"
        )))
    }

    /// What `actor` belongs to by the groups they own, read after `rows`.
    async fn belonging_by(
        &self,
        actor: &Actor,
        owned: Vec<GroupRow>,
        rows: Vec<Membership>,
    ) -> Result<Belonging, DbError> {
        let mut belonging = Belonging {
            owned: owned.len(),
            ..Belonging::default()
        };
        for g in owned {
            let id = g.group_id.clone();
            belonging.groups.insert(id, Belongs::owner_row(g));
        }
        let mut rows: BTreeMap<String, Membership> = rows
            .into_iter()
            .filter(|m| !belonging.groups.contains_key(&m.group_id))
            .map(|m| (m.group_id.clone(), m))
            .collect();
        let ids: Vec<String> = rows.keys().cloned().collect();
        belonging.memberships = rows.len();
        for g in self.store.active_groups(&ids).await? {
            let Some(row) = rows.remove(&g.id) else {
                continue;
            };
            let id = g.id.clone();
            let belongs = if g.owner == *actor {
                // Handed to them since.
                belonging.memberships -= 1;
                belonging.owned += 1;
                Belongs::owner(g)
            } else {
                Belongs::member(g, &row)
            };
            belonging.groups.insert(id, belongs);
        }
        Ok(belonging)
    }
}
