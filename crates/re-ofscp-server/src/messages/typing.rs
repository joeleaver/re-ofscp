//! Typing indicators in channels (§7.1 *Typing indicators*) and direct
//! conversations (§7.4 *Typing*): ephemeral,
//! never stored and never replayed. Which connection is typing where, and
//! when a `start` expires, is the WebSocket session's state
//! (`ws::typing`); this side checks access and fans the event out.

use ofscp_core::ws::{ChannelTyping, TypingState};
use ofscp_core::{Actor, DmId, LocalId};

use super::Messages;
use super::error::MessageError;
use super::fanout::Live;
use super::scope::Scope;
use crate::groups::Caller;
use crate::groups::access;

const NO_CHANNEL: &str = "no such channel";
const MAY_NOT_TYPE: &str = "you may not post in this channel";

impl Messages {
    /// The group of channel `channel_id`, if `actor` may type in it.
    /// Typing needs read access, and a channel the actor cannot read is
    /// answered as missing (§11.3). It also needs a `post:<type>` grant
    /// for some type, custom ones included: a reader who may post nothing
    /// is `403`. A reply-restricted poster may type (lost-conn/ofscp#37,
    /// decision 0017).
    pub async fn typing_target(
        &self,
        actor: &Actor,
        channel_id: &LocalId,
    ) -> Result<LocalId, MessageError> {
        let Some(group_id) = self.groups.channel_group(channel_id.as_str()).await? else {
            return Err(MessageError::NotFound(NO_CHANNEL));
        };
        let caller = Caller::Actor(actor.clone());
        let (g, channel) = self
            .readable(&caller, &group_id, channel_id.as_str())
            .await?;
        let (policy, cpolicy) = (g.group.policy(), channel.policy());
        let may_post_any = access::may_post_any(&g.standing, &policy, &cpolicy);
        if !may_post_any {
            return Err(MessageError::Forbidden(MAY_NOT_TYPE));
        }
        // A stored group's id is always a local id.
        LocalId::new(&group_id).map_err(|_| MessageError::NotFound(NO_CHANNEL))
    }

    /// Fan out `channel.typing` for `actor` in the channel, to the
    /// subscribers who can read it now.
    pub async fn typing(
        &self,
        group_id: &LocalId,
        channel_id: &LocalId,
        actor: &Actor,
        state: TypingState,
    ) {
        let live = Live::Typing(ChannelTyping {
            channel_id: channel_id.clone(),
            user: actor.clone(),
            state,
        });
        let scope = Scope::Channel {
            group_id: group_id.clone(),
            channel_id: channel_id.clone(),
        };
        self.fanout.deliver(&scope, live, None).await;
    }

    /// Fan out `dm.typing` for `actor` in conversation `dm_id` (§7.4
    /// *Typing*), to the other participant's connections here and the
    /// conversation's subscribers. The caller (`dms`) has checked that
    /// `actor` takes part and may type there.
    pub async fn dm_typing(&self, dm_id: &DmId, actor: &Actor, state: TypingState) {
        let live = Live::dm_typing(dm_id, actor, state);
        self.fanout
            .deliver(&Scope::dm(dm_id.clone()), live, None)
            .await;
    }
}
