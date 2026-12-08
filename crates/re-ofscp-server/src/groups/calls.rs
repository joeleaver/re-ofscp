//! Hosting calls in `call` channels: the groups side of §9.6.
//!
//! * The live call machine ([`CallBook`]) is handed to [`Groups`] once at
//!   startup, when this provider hosts calls. From then on `call` channels
//!   may be created and limited (`model.rs`), and every `Channel` object
//!   carries its call's live summary ([`Groups::channel_wire`]).
//! * The call permissions: who may join a channel's call, stay in it, and
//!   moderate it ([`access::may_call_action`] for the grant), each answered
//!   in the order §9.3 and §9.6 give, so the first failure is the answer.

use std::sync::Arc;

use re_ofscp_types::Actor;
use re_ofscp_types::groups::{Channel, ChannelType};

use super::access::{self, Standing, actions};
use super::model::StoredChannel;
use super::ops::{GroupError, ReadableGroup};
use super::{Caller, Groups};
use crate::calls::live::CallBook;
use crate::calls::{CallLimitAt, ChannelAccess, MoveTarget};
use crate::db::DbError;

/// A `call` channel the caller can read, for a moderation route (§9.6).
#[derive(Debug, Clone)]
pub struct ModeratedChannel {
    /// The group, with the caller's standing.
    pub group: ReadableGroup,
    /// The channel.
    pub channel: StoredChannel,
}

impl ModeratedChannel {
    /// Whether the caller holds call action `action` here (§9.6).
    pub fn grants(&self, action: &str) -> bool {
        access::may_call_action(
            &self.group.standing,
            &self.group.group.policy(),
            &self.channel.policy(),
            action,
        )
    }
}

impl Groups {
    /// Host calls from now on, in `book`. Called once, at startup; a second
    /// book is ignored (and logged), since channels already answer from the
    /// first.
    pub fn host_calls(&self, book: Arc<CallBook>) {
        if self.calls.set(book).is_err() {
            tracing::error!("a second call book was offered and ignored");
        }
    }

    /// Whether this provider hosts calls (§9.1): `call` channels may be
    /// created, and carry `callLimit`.
    pub fn hosts_calls(&self) -> bool {
        self.calls.get().is_some()
    }

    /// The live calls, when this provider hosts them.
    pub fn call_book(&self) -> Option<&Arc<CallBook>> {
        self.calls.get()
    }

    /// The canonical `Channel` object (§5.2), its `call` summary live from
    /// the call machine when this provider hosts calls (§9.6).
    pub fn channel_wire(&self, channel: &StoredChannel) -> Channel {
        let mut wire = channel.to_wire();
        if channel.kind == ChannelType::Call
            && let Some(book) = self.calls.get()
        {
            wire.call = Some(book.summary(&channel.group_id, &channel.id));
        }
        wire
    }

    /// Tell the live call of a channel whose `callLimit` was just written
    /// (§9.6: it applies to later joins and to the call's `limits`).
    pub(super) fn call_limit_changed(&self, before: &StoredChannel, after: &StoredChannel) {
        if before.call_limit != after.call_limit
            && let Some(book) = self.calls.get()
        {
            let at = CallLimitAt::new(after.call_limit, after.revision);
            book.set_call_limit(&before.group_id, &before.id, at);
        }
    }

    /// What `call.join` finds about a channel (§9.3 steps 2 and 3, in
    /// order): unreadable or missing, not a `call` channel, no `call:join`,
    /// or allowed (with `call:move`, which may exceed `callLimit`).
    pub async fn call_join_access(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
    ) -> Result<ChannelAccess, GroupError> {
        let caller = Caller::Actor(actor.clone());
        let (g, channel) = match readable(self.read_channel(&caller, group_id, channel_id).await)? {
            Some(found) => found,
            None => return Ok(ChannelAccess::Unreadable),
        };
        if channel.kind != ChannelType::Call {
            return Ok(ChannelAccess::NotCallChannel);
        }
        let (policy, cpolicy) = (g.group.policy(), channel.policy());
        if !access::may_call_action(&g.standing, &policy, &cpolicy, actions::CALL_JOIN) {
            return Ok(ChannelAccess::NoJoin);
        }
        Ok(ChannelAccess::Allowed {
            exceed_call_limit: access::may_call_action(
                &g.standing,
                &policy,
                &cpolicy,
                actions::CALL_MOVE,
            ),
            call_limit: CallLimitAt::new(channel.call_limit, channel.revision),
        })
    }

    /// Whether a participant may stay in a channel's call (§9.3, *Losing
    /// access*): it can still read the channel and holds `call:join`.
    /// `false` for a channel that is gone; an error when access cannot be
    /// vouched for either way.
    pub async fn may_stay_in_call(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
    ) -> Result<bool, GroupError> {
        Ok(matches!(
            self.call_join_access(actor, group_id, channel_id).await?,
            ChannelAccess::Allowed { .. }
        ))
    }

    /// The channel a moderation route acts on (§9.6): `404` when the
    /// caller cannot read it (or it does not exist) and `400` when it is not
    /// a `call` channel. The permission is checked by the route, after it
    /// has found the call and the participant (§9.6: those answer `404`
    /// first).
    pub async fn moderated_channel(
        &self,
        actor: &Actor,
        group_id: &str,
        channel_id: &str,
    ) -> Result<ModeratedChannel, GroupError> {
        let caller = Caller::Actor(actor.clone());
        let (group, channel) = self.read_channel(&caller, group_id, channel_id).await?;
        Ok(ModeratedChannel { group, channel })
    }

    /// The subset rule against a call participant (§9.6, as §5.7): the
    /// owner is never a target, a member only for a moderator whose
    /// permissions cover the member's role, and an actor without a
    /// membership (a remote reader of a public channel) always.
    pub async fn may_moderate_participant(
        &self,
        moderator: &ModeratedChannel,
        target: &Actor,
    ) -> Result<bool, DbError> {
        let group = &moderator.group.group;
        let standing = self.standing(&Caller::Actor(target.clone()), group).await?;
        Ok(match standing {
            Standing::Owner => false,
            Standing::Outsider => true,
            Standing::Member(role) => {
                access::may_act_on(&moderator.group.standing, &role, &group.policy())
            }
        })
    }

    /// What a move finds about its target channel (§9.6), after the
    /// moderator's `call:move` in the source: the target must be a `call`
    /// channel of the group the moderator can read (`400`), the moderator
    /// must hold `call:move` there too (`403`, an error), and the
    /// participant must be able to read it and hold `call:join` there
    /// ([`MoveTarget::Denied`]).
    pub async fn move_target(
        &self,
        moderator: &Actor,
        participant: &Actor,
        group_id: &str,
        to_channel: &str,
    ) -> Result<MoveTarget, GroupError> {
        let caller = Caller::Actor(moderator.clone());
        // A target the moderator cannot read is, to the moderator, one that
        // does not exist (§11.3), so it answers as a missing one: `400`.
        let found = readable(self.read_channel(&caller, group_id, to_channel).await)?;
        let Some((g, channel)) = found.filter(|(_, c)| c.kind == ChannelType::Call) else {
            return Ok(MoveTarget::NotCallChannel);
        };
        if !access::may_call_action(
            &g.standing,
            &g.group.policy(),
            &channel.policy(),
            actions::CALL_MOVE,
        ) {
            return Err(GroupError::Forbidden(NO_MOVE_TARGET));
        }
        if !self
            .may_stay_in_call(participant, group_id, to_channel)
            .await?
        {
            return Ok(MoveTarget::Denied);
        }
        Ok(MoveTarget::Allowed {
            call_limit: CallLimitAt::new(channel.call_limit, channel.revision),
        })
    }
}

/// Why a move is refused when the moderator lacks `call:move` in the
/// target channel (§9.6: it needs `call:move` in both).
const NO_MOVE_TARGET: &str = "you may not move participants into that channel";

/// A channel read where unreadable and missing are `None` (§11.3), as is a
/// row deleted under the read; other failures stay errors.
fn readable<T>(read: Result<T, GroupError>) -> Result<Option<T>, GroupError> {
    match read {
        Ok(found) => Ok(Some(found)),
        Err(GroupError::NotFound(_) | GroupError::Forbidden(_)) => Ok(None),
        Err(GroupError::Unknown(DbError::Vanished(_))) => Ok(None),
        Err(e) => Err(e),
    }
}
