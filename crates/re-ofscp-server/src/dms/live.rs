//! A conversation on the WebSocket (spec §7.4 *Real-time*, *Typing*;
//! §6.9; docs/decisions/0036): the hub's [`DmTopics`].
//!
//! - A `dmId` subscription is authorized by the participant rule alone,
//!   for a local or a remote actor (§8.5: a remote participant connects
//!   here directly); a non-participant's is refused as an unknown topic.
//! - A resume replays the conversation's log after `since` as a
//!   channel's does (decision 0017's truncation rules), as `dm.message`.
//! - A participant's `typing.start` is delivered, dropped or refused as
//!   their next DM would be (§6.9): refused `dm_refused` where it would be
//!   refused, dropped where it would be a request. Only the other
//!   participant's consent applies, and only when they are a user of this
//!   provider.

use ofscp_core::{Actor, DmId};

use super::gate::Verdict;
use super::store::Consent;
use super::{DmError, Dms};
use crate::messages::Scope;
use crate::ws::dm_topics::{DmTopics, DmTypingVerdict, TypingFuture};
use crate::ws::seams::{AccessFuture, ReplayFuture, SeamError, TopicAccess};

fn seam(e: impl std::fmt::Display) -> SeamError {
    SeamError(e.to_string())
}

impl Dms {
    /// `actor`'s counterparty in `dm_id`, for the hub.
    async fn live_counterparty(
        &self,
        actor: &Actor,
        dm_id: &DmId,
    ) -> Result<Option<Actor>, SeamError> {
        self.participant(actor, dm_id).await.map_err(seam)
    }

    /// What becomes of `actor`'s typing in `dm_id` with `other`.
    async fn typing_verdict(
        &self,
        actor: &Actor,
        dm_id: &DmId,
        other: &Actor,
    ) -> Result<DmTypingVerdict, DmError> {
        if !other.is_local_to(&self.home) {
            return Ok(DmTypingVerdict::Deliver);
        }
        Ok(match self.may_deliver(actor, dm_id, other).await? {
            Verdict::Deliver(Consent::Accepted) => DmTypingVerdict::Deliver,
            Verdict::Deliver(_) | Verdict::Pending => DmTypingVerdict::Drop,
            Verdict::Refused => DmTypingVerdict::Refused,
        })
    }
}

impl DmTopics for Dms {
    fn check<'a>(&'a self, actor: &'a Actor, dm_id: &'a DmId) -> AccessFuture<'a> {
        Box::pin(async move {
            Ok(match self.live_counterparty(actor, dm_id).await? {
                Some(_) => TopicAccess::Readable,
                None => TopicAccess::Unreadable,
            })
        })
    }

    fn replay<'a>(&'a self, actor: &'a Actor, dm_id: &'a DmId, since: &'a str) -> ReplayFuture<'a> {
        Box::pin(async move {
            if self.live_counterparty(actor, dm_id).await?.is_none() {
                // Granted a moment ago, and no longer: nothing to replay,
                // and the access re-check ends the subscription.
                return Ok(crate::ws::seams::Replay {
                    events: Vec::new(),
                    truncated: true,
                });
            }
            let scope = Scope::dm(dm_id.clone());
            self.messages
                .replay_scope(&scope, since)
                .await
                .map_err(seam)
        })
    }

    fn typing<'a>(&'a self, actor: &'a Actor, dm_id: &'a DmId) -> TypingFuture<'a> {
        Box::pin(async move {
            let Some(other) = self.live_counterparty(actor, dm_id).await? else {
                return Ok(DmTypingVerdict::NotFound);
            };
            self.typing_verdict(actor, dm_id, &other)
                .await
                .map_err(seam)
        })
    }
}
