//! Direct conversations on the WebSocket (spec §7.4 *Real-time*;
//! docs/decisions/0036).
//!
//! A `dmId` is a subscription topic in the same registry as channel ids
//! (`dm_…`, which no channel id is). Every place the hub asks about a
//! topic goes through [`Hub::topic_access`] and [`Hub::topic_replay`],
//! which send a `dm_…` topic to the [`DmTopics`] seam (the participant
//! rule, `dms`) and anything else to the channel seams. A `dm_…` topic is
//! never a channel's, so a malformed one is unreadable rather than handed
//! to the channel checks; while no DM layer is attached every one is.
//!
//! `typing.start|stop` naming a `dmId` asks [`Hub::dm_typing`] whether the
//! typist's indicator is delivered (§7.4 *Typing*, §6.9).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use ofscp_core::DmId;
use re_ofscp_types::Actor;

use super::Hub;
use super::seams::{AccessFuture, Replay, ReplayFuture, SeamError, TopicAccess};
use crate::messages::DM_PREFIX;

/// What becomes of a participant's `typing.start` in a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmTypingVerdict {
    /// Deliver it.
    Deliver,
    /// Drop it without an answer: the typist's next DM would be a message
    /// request (§6.9).
    Drop,
    /// `error` `dm_refused`: the typist's next DM would be refused (§6.9,
    /// §6.8).
    Refused,
    /// `error` `not_found`: no such conversation for the typist (§7.4
    /// *Non-participants answer as unknown*).
    NotFound,
}

/// Boxed future returned by [`DmTopics::typing`].
pub type TypingFuture<'a> =
    Pin<Box<dyn Future<Output = Result<DmTypingVerdict, SeamError>> + Send + 'a>>;

/// What the hub needs from direct messages. Implemented by `dms::Dms`.
pub trait DmTopics: Send + Sync {
    /// Whether `actor` (local or remote) is a participant of `dm_id`.
    fn check<'a>(&'a self, actor: &'a Actor, dm_id: &'a DmId) -> AccessFuture<'a>;

    /// The conversation's `dm.message` events after `since`, as for a
    /// channel (decision 0017's truncation rules).
    fn replay<'a>(&'a self, actor: &'a Actor, dm_id: &'a DmId, since: &'a str) -> ReplayFuture<'a>;

    /// What becomes of `actor`'s `typing.start` in `dm_id`.
    fn typing<'a>(&'a self, actor: &'a Actor, dm_id: &'a DmId) -> TypingFuture<'a>;
}

/// The conversation `topic` names, when it is a `dm_…` topic: `Err` for
/// one that is no well-formed `dmId`.
pub fn dm_topic(topic: &str) -> Option<Result<DmId, ()>> {
    topic
        .starts_with(DM_PREFIX)
        .then(|| DmId::parse(topic).map_err(|_| ()))
}

fn truncated() -> Replay {
    Replay {
        events: Vec::new(),
        truncated: true,
    }
}

impl Hub {
    /// Answer `dm_…` topics and DM typing through `dms` from now on, held
    /// weakly (`dms` holds the hub). Set once; a later call changes
    /// nothing.
    pub(crate) fn attach_dms(&self, dms: &Arc<dyn DmTopics>) {
        if self.dms.set(Arc::downgrade(dms)).is_err() {
            tracing::warn!("a second DM layer was offered and ignored");
        }
    }

    fn dms(&self) -> Option<Arc<dyn DmTopics>> {
        self.dms.get().and_then(Weak::upgrade)
    }

    /// Whether `actor` may read `topic` now: the participant rule for a
    /// `dmId`, effective read access for a channel.
    pub(crate) async fn topic_access(
        &self,
        actor: &Actor,
        topic: &str,
    ) -> Result<TopicAccess, SeamError> {
        match dm_topic(topic) {
            None => self.seams.topics.check(actor, topic).await,
            Some(Ok(dm_id)) => match self.dms() {
                Some(dms) => dms.check(actor, &dm_id).await,
                None => Ok(TopicAccess::Unreadable),
            },
            Some(Err(())) => Ok(TopicAccess::Unreadable),
        }
    }

    /// What a resume of `topic` after `since` replays.
    pub(crate) async fn topic_replay(
        &self,
        actor: &Actor,
        topic: &str,
        since: &str,
    ) -> Result<Replay, SeamError> {
        match dm_topic(topic) {
            None => self.seams.timeline.replay(actor, topic, since).await,
            Some(Ok(dm_id)) => match self.dms() {
                Some(dms) => dms.replay(actor, &dm_id, since).await,
                None => Ok(truncated()),
            },
            Some(Err(())) => Ok(truncated()),
        }
    }

    /// What becomes of `actor`'s `typing.start` in `dm_id`: not found
    /// while no DM layer is attached.
    pub(crate) async fn dm_typing(
        &self,
        actor: &Actor,
        dm_id: &DmId,
    ) -> Result<DmTypingVerdict, SeamError> {
        match self.dms() {
            Some(dms) => dms.typing(actor, dm_id).await,
            None => Ok(DmTypingVerdict::NotFound),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_dm_prefixed_topics_are_conversations() {
        assert!(dm_topic("chn_1").is_none());
        assert_eq!(dm_topic("dm_short"), Some(Err(())));
        let id = format!("dm_{}", "a".repeat(64));
        assert_eq!(dm_topic(&id), Some(Ok(DmId::parse(&id).unwrap())));
    }
}
