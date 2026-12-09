//! Web Push for direct messages (spec §10.3; docs/decisions/0036, *Read
//! markers and push*, and 0024).
//!
//! A DM delivered to a local user's inbox is pushed to their
//! subscriptions when they have no live WebSocket connection, unless it
//! was delivered as a message request (§6.9) or its author is someone
//! they block (§6.8). The push carries `data.type` `dm`, the `dmId` and
//! the `messageId`, tagged `dm:<dmId>`. It goes through the provider's one
//! push sender and its rules (`push/`): its queue, lanes and pacing, the
//! check of the account and the device key before every attempt, and the
//! outbound rules.
//!
//! Like a channel push, the job names the message and holds nothing of
//! it; what the push says is made just before each attempt, retries
//! included, by [`Source::payload`] here, which reads afresh that:
//!
//! - the recipient still has no live connection (§10.3);
//! - the message is still in the conversation's log and not deleted;
//! - the recipient's conversation is still `accepted`: never for a
//!   request, and never once they declined it;
//! - the recipient does not block the author.

use std::sync::Arc;

use ofscp_core::wire::{PushData, PushKind, PushPayload};
use ofscp_core::{Actor, DmId};
use serde_json::Map;

use super::store::Consent;
use super::{DmError, Dms};
use crate::messages::model::StoredMessage;
use crate::messages::{DM_GROUP, Scope};
use crate::privacy::Liveness as _;
use crate::push::{DM_KIND, Job, PayloadFuture, Push, Source, preview};

impl Dms {
    /// Push DMs through `push` from now on, which asks this what each push
    /// says. Attached once; a later call changes nothing.
    pub fn attach_push(self: &Arc<Self>, push: &Arc<Push>) {
        if self.push.set(push.clone()).is_err() {
            tracing::warn!("direct messages are already attached to web push; ignoring another");
            return;
        }
        let this: Arc<dyn Source> = self.clone();
        push.attach_dms(Arc::downgrade(&this));
    }

    /// Offer a push of `message`, just delivered to `recipient`'s inbox in
    /// `dm_id` as an accepted conversation's, if they have no live
    /// connection. Never waits.
    pub(super) fn offer_push(&self, recipient: &Actor, dm_id: &DmId, message: &StoredMessage) {
        let Some(push) = self.push.get() else {
            return;
        };
        if self.hub.is_connected(recipient) {
            return;
        }
        push.offer(Job {
            owner: recipient.clone(),
            kind: DM_KIND,
            channel_id: dm_id.to_string(),
            group_id: DM_GROUP.to_owned(),
            message_id: message.id.to_string(),
        });
    }

    /// What `job`'s push says now, or `None` if it is not to be sent
    /// (module docs).
    async fn dm_payload(&self, job: &Job) -> Result<Option<PushPayload>, DmError> {
        let Ok(dm_id) = DmId::parse(&job.channel_id) else {
            return Ok(None);
        };
        let owner = &job.owner;
        if self.hub.is_connected(owner) {
            return Ok(None);
        }
        let scope = Scope::dm(dm_id.clone());
        let Some(m) = self
            .messages
            .store()
            .message(scope.log_key(), &job.message_id)
            .await?
        else {
            return Ok(None);
        };
        if m.is_deleted() || m.author == *owner {
            return Ok(None);
        }
        // Read after the message, so nothing read before the recipient
        // declined or blocked is sent after it.
        let accepted = self
            .store
            .entry(owner, &dm_id)
            .await?
            .is_some_and(|e| e.consent == Consent::Accepted && e.peer == m.author);
        if !accepted || self.rel.blocks.blocked(owner, &m.author).await? {
            return Ok(None);
        }
        Ok(Some(PushPayload {
            title: preview::title(DM_KIND, &m.author, &self.home),
            body: preview::preview(m.doc.content.as_ref(), m.doc.title.as_deref()),
            tag: format!("dm:{dm_id}"),
            data: PushData {
                kind: PushKind::Dm,
                group_id: None,
                channel_id: None,
                message_id: Some(m.id),
                dm_id: Some(dm_id),
                call_id: None,
                video: None,
                reason: None,
                extra: Map::new(),
            },
        }))
    }
}

impl Source for Dms {
    fn payload<'a>(&'a self, job: &'a Job) -> PayloadFuture<'a> {
        Box::pin(async move {
            match self.dm_payload(job).await {
                Ok(payload) => payload,
                Err(e) => {
                    tracing::error!(error = %e, message = %job.message_id,
                        "checking a DM push failed; it is not sent");
                    None
                }
            }
        })
    }
}
