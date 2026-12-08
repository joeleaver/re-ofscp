//! What a join rests on, judged again around its write.
//!
//! A join is decided from the group as read (its policy, or an invite's
//! standing), and rhypedb has no transaction spanning that read and the
//! membership's write. So the decision is made again on the group as it is
//! once the row is written but still pending, before anyone is a member,
//! and once more when it is active. A change that committed before that
//! last read is seen by it, and the join is taken back; one that commits
//! after it came after the join. A pending join request is dropped only
//! past the last check, so a join taken back leaves it pending (§5.7,
//! lost-conn/ofscp#39).

use super::Groups;
use super::access::{self, JoinGate};
use super::invite_store::StoredInvite;
use super::model::StoredGroup;
use super::ops::GroupError;

pub(super) const INVITE_ONLY: &str = "this group is joined by invitation only";
pub(super) const NO_LONGER_REQUESTS: &str = "the group no longer takes join requests";
const POLICY_CHANGED: &str = "the group's join policy changed meanwhile; retry";

/// What lets an actor into a group, and so must still hold when they are
/// in.
#[derive(Debug, Clone)]
pub(super) enum Admission {
    /// Nothing the group can withdraw: the provider's own writes.
    Unconditional,
    /// A join while the group is open to anyone.
    Open,
    /// An approved join request: the group is not invite-only.
    Approval,
    /// This invite: it is neither revoked nor expired (§5.6), and still
    /// grants its role, which the group still has. How many uses it has
    /// left is not asked again: this join holds one of them.
    Invite(Box<StoredInvite>),
    /// This invite, redeemed by a guest account as `guest` (§4.8): it is
    /// neither revoked nor expired, and its creator still holds `manage`.
    GuestInvite(Box<StoredInvite>),
}

impl Groups {
    /// Whether `group`, as read, still admits by `admission`; the refusal
    /// otherwise.
    pub(super) async fn admits(
        &self,
        group: &StoredGroup,
        admission: &Admission,
    ) -> Result<(), GroupError> {
        let gate = access::join_gate(&group.policy());
        match (admission, gate) {
            (Admission::Unconditional, _)
            | (Admission::Open, JoinGate::Open)
            | (Admission::Approval, JoinGate::Open | JoinGate::Request) => Ok(()),
            (Admission::Open, JoinGate::Request) => Err(GroupError::Conflict(POLICY_CHANGED)),
            (Admission::Open, JoinGate::InviteOnly) => Err(GroupError::Forbidden(INVITE_ONLY)),
            (Admission::Approval, JoinGate::InviteOnly) => {
                Err(GroupError::Conflict(NO_LONGER_REQUESTS))
            }
            (Admission::Invite(invite), _) => self.still_redeems(invite, group).await,
            (Admission::GuestInvite(invite), _) => self.still_redeems_as_guest(invite, group).await,
        }
    }

    /// [`Self::admits`], of `group_id` as it is now.
    pub(super) async fn still_admits(
        &self,
        group_id: &str,
        admission: &Admission,
    ) -> Result<(), GroupError> {
        if matches!(admission, Admission::Unconditional) {
            return Ok(());
        }
        let group = self.live_group(group_id).await?;
        self.admits(&group, admission).await
    }
}
