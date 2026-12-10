//! Replaying a channel's timeline after a resume cursor (§7.1 "Resuming
//! after a disconnect"; decision 0017): the channel's access check here,
//! the log's positions in [`super::ScopedLog::replay_after`]. A direct
//! conversation's log replays the same way (§7.4 *Real-time*), its
//! participant rule checked by `dms::live`.
//!
//! A timeline position is taken by every create, edit and delete, and a
//! live event carries its position as `cursor` (`t{n}`, the space REST
//! history pages in). A `subscribe` with `since: {channel: cursor}`
//! replays positions after the cursor, oldest first: a create as
//! `message.created`, an edit as `message.updated` and a delete as
//! `message.deleted`, each with its own cursor. An edit or create replays
//! the message as it stands now, so an edit made after a disconnect is
//! not shown twice in two states. Positions nothing landed on (a write
//! that failed after taking its position) are skipped.
//!
//! The resume is truncated, and the client backfills through history
//! (§7.2), when the cursor is not a timeline cursor of this channel, is of
//! another generation of the log (a direct conversation's log rebuilt by
//! a guest upgrade since, or another conversation's: §7.4 *Cursors across
//! a merge*, lost-conn/ofscp#78; `log_moves.rs`), names a position past
//! the end, or leaves more than [`MAX_REPLAY`] positions to replay.
//! Reactions and typing are not timeline events and are never replayed.

use std::sync::Arc;

use ofscp_core::Actor;

use super::Messages;
use super::error::MessageError;
use super::pager::Mark;
use super::scope::Scope;
use super::scoped_read::Replayed;
use crate::groups::Caller;
use crate::ws::protocol;
use crate::ws::seams::{Replay, ReplayFuture, SeamError, Timeline};

/// Most timeline positions one resume replays.
pub const MAX_REPLAY: i64 = 200;

/// The provider's [`Timeline`], over its message log.
#[derive(Debug, Clone)]
pub struct MessageTimeline {
    messages: Arc<Messages>,
}

impl MessageTimeline {
    /// Replays from `messages`.
    pub fn new(messages: Arc<Messages>) -> Self {
        Self { messages }
    }
}

impl Timeline for MessageTimeline {
    fn replay<'a>(&'a self, actor: &'a Actor, topic: &'a str, since: &'a str) -> ReplayFuture<'a> {
        Box::pin(async move {
            self.messages
                .replay(actor, topic, since)
                .await
                .map_err(|e| SeamError(e.to_string()))
        })
    }
}

fn truncated() -> Replay {
    Replay {
        events: Vec::new(),
        truncated: true,
    }
}

impl Messages {
    /// The events of channel `channel_id` after `since`, as `actor` may
    /// see them now. A channel the actor cannot read replays nothing and
    /// is truncated: the subscribe that asked was granted a moment ago,
    /// and the access re-check ends it.
    pub async fn replay(
        &self,
        actor: &Actor,
        channel_id: &str,
        since: &str,
    ) -> Result<Replay, MessageError> {
        // A cursor that cannot be this channel's needs no lookup.
        if Mark::parse(since).is_none() {
            return Ok(truncated());
        }
        let Some(group_id) = self.groups.channel_group(channel_id).await? else {
            return Ok(truncated());
        };
        let caller = Caller::Actor(actor.clone());
        match self.readable(&caller, &group_id, channel_id).await {
            Ok(_) => {}
            Err(MessageError::NotFound(_) | MessageError::Forbidden(_)) => return Ok(truncated()),
            Err(e) => return Err(e),
        }
        let Some(scope) = Scope::channel(&group_id, channel_id) else {
            return Ok(truncated());
        };
        self.replay_scope(&scope, since).await
    }

    /// The events of `scope`'s log after `since`, once the caller has
    /// checked who may see them: a channel's above, a direct
    /// conversation's participants (`dms::live`), whose events are
    /// `dm.message`.
    pub async fn replay_scope(&self, scope: &Scope, since: &str) -> Result<Replay, MessageError> {
        let Some(since) = Mark::parse(since) else {
            return Ok(truncated());
        };
        let Some(replayed) = self.in_scope(scope).replay_after(since).await? else {
            return Ok(truncated());
        };
        let now = self.now();
        let events = replayed
            .iter()
            .map(Replayed::live)
            .map(|live| protocol::event(live.kind(), None, live.data(), now))
            .collect();
        Ok(Replay {
            events,
            truncated: false,
        })
    }
}
