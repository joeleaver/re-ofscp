//! Where one actor stands in one group (docs/decisions/0020, *Where someone
//! stands*), as it was at a single moment.
//!
//! The owner is `Group.owner` and a member is a row, so this takes a read of
//! each, and the group can change hands between them: its new owner may have
//! no row when theirs is looked for, and an owner's row is no membership. So
//! the group is read before the row and again after. At one revision both
//! times, the owner and the policy were those when the row was read, for
//! nothing changes either without moving the revision. Otherwise it is all
//! read again, and what never holds still grants nothing.

use std::time::Duration;

use re_ofscp_types::Actor;
use re_ofscp_types::wire::Member;

use super::access::Standing;
use super::member_ops::{owner_member, row_member};
use super::members::StoredMember;
use super::model::StoredGroup;
use super::ops::GroupError;
use super::{Caller, Groups};
use crate::db::DbError;

pub(super) const GROUP_KEPT_CHANGING: &str = "the group kept changing; retry";

/// How often a read of a group and its rows is run in all while the group
/// keeps changing.
pub(super) const LOOKS: u32 = 5;
/// The pause after the first; each later one is twice as long (5, 10, 20 and
/// 40 ms), and there is none after the last.
const LOOK_BACKOFF: Duration = Duration::from_millis(5);

/// Pause after look `attempt` (from 1) found the group changed.
pub(super) async fn look_again(attempt: u32) {
    if attempt < LOOKS {
        tokio::time::sleep(LOOK_BACKOFF * (1 << (attempt - 1))).await;
    }
}

/// Where someone stood in a group, with the group as it was then.
#[derive(Debug)]
pub(super) struct Placed {
    pub group: StoredGroup,
    pub standing: Standing,
    /// The row of a [`Standing::Member`].
    row: Option<StoredMember>,
}

impl Placed {
    /// They own the group, or no row is theirs to have in it.
    fn without_row(group: StoredGroup, standing: Standing) -> Self {
        Self {
            group,
            standing,
            row: None,
        }
    }

    /// Them as a `Member` (§5.7), if they were one.
    pub fn member(&self) -> Result<Option<Member>, DbError> {
        match (&self.standing, &self.row) {
            (Standing::Owner, _) => owner_member(&self.group).map(Some),
            (_, row) => row.as_ref().map(row_member).transpose(),
        }
    }
}

/// What one look found.
enum Look {
    Placed(Box<Placed>),
    /// The group changed meanwhile: as it is now, if it is still there.
    Changed(Option<Box<StoredGroup>>),
}

impl Groups {
    /// Whether `group` (as read) has held still since.
    pub(super) async fn unmoved(&self, group: &StoredGroup) -> Result<bool, DbError> {
        let now = self.store.group(&group.id).await?;
        Ok(now.is_some_and(|g| g.revision == group.revision))
    }

    /// Look once, from `group` as read.
    async fn look(&self, caller: &Caller, group: StoredGroup) -> Result<Look, DbError> {
        let Caller::Actor(actor) = caller else {
            return Ok(Look::Placed(Box::new(Placed::without_row(
                group,
                Standing::Outsider,
            ))));
        };
        if *actor == group.owner {
            return Ok(Look::Placed(Box::new(Placed::without_row(
                group,
                Standing::Owner,
            ))));
        }
        let row = self.store.member(&group.id, actor).await?;
        Ok(match self.store.group(&group.id).await? {
            Some(now) if now.revision == group.revision => Look::Placed(Box::new(Placed {
                standing: match &row {
                    Some(m) => Standing::Member(m.role.clone()),
                    None => Standing::Outsider,
                },
                group,
                row,
            })),
            now => Look::Changed(now.map(Box::new)),
        })
    }

    /// Where `caller` stands with `group` (as just read), for reading it:
    /// `None` if it is gone. In a group that changes at every look, an
    /// outsider, so that no one is shown what they may never have been let
    /// see.
    pub(super) async fn place(
        &self,
        caller: &Caller,
        mut group: StoredGroup,
    ) -> Result<Option<Placed>, DbError> {
        for attempt in 1..=LOOKS {
            match self.look(caller, group).await? {
                Look::Placed(placed) => return Ok(Some(*placed)),
                Look::Changed(None) => return Ok(None),
                Look::Changed(Some(now)) => group = *now,
            }
            look_again(attempt).await;
        }
        tracing::warn!(
            group_id = %group.id,
            "the group kept changing while someone's standing in it was read; taking them for an outsider"
        );
        Ok(Some(Placed::without_row(group, Standing::Outsider)))
    }

    /// [`Self::place`] for acting on the group. It answers `group` itself or
    /// a fresh read of it ([`Self::live_group`]): `404` if it is gone, and `409` if it changes at every look.
    pub(super) async fn place_to_act(
        &self,
        actor: &Actor,
        group: StoredGroup,
    ) -> Result<Placed, GroupError> {
        let caller = Caller::Actor(actor.clone());
        let group_id = group.id.clone();
        let mut read = Some(group);
        for attempt in 1..=LOOKS {
            let group = match read.take() {
                Some(group) => group,
                // Not the last look's own: that one need not be settled.
                None => self.live_group(&group_id).await?,
            };
            if let Look::Placed(placed) = self.look(&caller, group).await? {
                return Ok(*placed);
            }
            look_again(attempt).await;
        }
        Err(GroupError::Conflict(GROUP_KEPT_CHANGING))
    }

    /// Where `caller` stands with `group` (as just read): an outsider if it
    /// is gone, or kept changing.
    pub async fn standing(
        &self,
        caller: &Caller,
        group: &StoredGroup,
    ) -> Result<Standing, DbError> {
        let placed = self.place(caller, group.clone()).await?;
        Ok(placed.map_or(Standing::Outsider, |p| p.standing))
    }
}
