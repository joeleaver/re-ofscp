//! `member.updated` (§5.7), delivered with access checked at publish
//! ([`Hub::publish_to_group_readers`], closing decision 0010's commit→hold
//! window).

use std::sync::{Arc, Weak};

use futures_util::future::BoxFuture;

use ofscp_core::LocalId;
use ofscp_core::ws::MemberUpdated;
use re_ofscp_types::wire::Member;

use super::Hub;
use crate::groups::{Groups, MemberEvents, MembershipPrivacy};

/// The event type (§5.7).
pub const MEMBER_UPDATED: &str = "member.updated";

impl Hub {
    /// Emit `member.updated` for `member` of `group_id` (§5.7): to every
    /// live subscription on the group's channels that can still read its
    /// channel and whose actor the member list shows `member` to (judged
    /// with `privacy` for a non-member, [`Hub::publish_to_group_readers`]),
    /// and to the member's own connections. If the access check cannot be
    /// read, only the member is told, and the other subscribers are closed
    /// so they reconnect and re-fetch member lists (logged).
    pub async fn member_updated(
        self: &Arc<Self>,
        groups: &Groups,
        privacy: &dyn MembershipPrivacy,
        group_id: &str,
        member: &Member,
    ) {
        let Ok(id) = LocalId::new(group_id) else {
            tracing::warn!(group_id, "member.updated for a malformed group id");
            return;
        };
        let data = match serde_json::to_value(MemberUpdated {
            group_id: id,
            member: member.clone(),
        }) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "encoding member.updated failed");
                return;
            }
        };
        self.publish_to_group_readers(
            groups,
            privacy,
            group_id,
            &member.user,
            MEMBER_UPDATED,
            &data,
        )
        .await;
        self.send_to_actor(&member.user, MEMBER_UPDATED, data);
    }
}

/// Sends the groups module's `member.updated` events through the hub,
/// from the changes' own tasks ([`Groups::on_member_events`]), for as long
/// as the hub lives, judging non-members' view of a member with the
/// profiles' membership privacy.
pub(crate) struct HubMemberEvents {
    pub(crate) hub: Weak<Hub>,
    pub(crate) privacy: Arc<dyn MembershipPrivacy>,
}

impl MemberEvents for HubMemberEvents {
    fn member_updated<'a>(
        &'a self,
        groups: &'a Groups,
        group_id: &'a str,
        member: &'a Member,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Some(hub) = self.hub.upgrade() {
                hub.member_updated(groups, self.privacy.as_ref(), group_id, member)
                    .await;
            }
        })
    }
}
