//! Pushing new entries (§10.3): offering one to [`Push`] when it is made,
//! and, when its turn comes, deciding afresh whether and what to send.

use std::collections::BTreeMap;
use std::sync::Weak;

use ofscp_core::Actor;
use ofscp_core::wire::{PushData, PushKind, PushPayload};
use serde_json::Map;

use super::Notifications;
use super::create::{Candidates, MakeError};
use super::store::{StoredEntry, kind};
use crate::privacy::Liveness as _;
use crate::push::{Job, PayloadFuture, Source, preview};
use crate::ws::Hub;

impl Notifications {
    /// Offer a push of `entry` to its `owner` if they have no live
    /// connection. Never waits.
    pub(super) fn offer_push(&self, hub: &Hub, owner: &Actor, entry: &StoredEntry) {
        let Some(push) = self.push.get() else {
            return;
        };
        if hub.is_connected(owner) {
            return;
        }
        push.offer(Job {
            owner: owner.clone(),
            kind: match entry.kind.as_str() {
                kind::MENTION => kind::MENTION,
                kind::REPLY => kind::REPLY,
                _ => kind::MESSAGE,
            },
            channel_id: entry.channel_id.clone(),
            group_id: entry.group_id.clone(),
            message_id: entry.message_id.clone(),
        });
    }

    /// What `job`'s push says now, or `None` if it is not to be sent: the
    /// message is gone, or its user may no longer be told of it or is
    /// connected by now (they read it in their feed). The rules
    /// are read after the message, so no text read before a user lost
    /// access is sent after it.
    async fn push_payload(&self, job: &Job) -> Result<Option<PushPayload>, MakeError> {
        let found = self
            .messages
            .by_ids(std::slice::from_ref(&job.message_id))
            .await?;
        let Some(m) = found.into_iter().next() else {
            return Ok(None);
        };
        // Only a channel's message has a channel push.
        let Some((group_id, channel_id)) = m.scope.as_channel() else {
            return Ok(None);
        };
        if m.is_deleted() || channel_id.as_str() != job.channel_id {
            return Ok(None);
        }
        let (group_id, channel_id) = (group_id.clone(), channel_id.clone());
        let want: Candidates = BTreeMap::from([(job.owner.handle().to_owned(), job.kind)]);
        let allowed = self
            .permitted(&job.channel_id, &job.group_id, &want)
            .await?;
        if !allowed.iter().any(|(actor, _)| *actor == job.owner) {
            return Ok(None);
        }
        let hub = self.hub.get().and_then(Weak::upgrade);
        if hub.is_some_and(|hub| hub.is_connected(&job.owner)) {
            return Ok(None);
        }
        Ok(Some(PushPayload {
            title: preview::title(job.kind, &m.author, &self.home),
            body: preview::preview(m.doc.content.as_ref(), m.doc.title.as_deref()),
            tag: format!("chan:{group_id}"),
            data: PushData {
                kind: match job.kind {
                    kind::MENTION => PushKind::Mention,
                    kind::REPLY => PushKind::Reply,
                    _ => PushKind::Message,
                },
                group_id: Some(group_id),
                channel_id: Some(channel_id),
                message_id: Some(m.id),
                dm_id: None,
                call_id: None,
                video: None,
                reason: None,
                extra: Map::new(),
            },
        }))
    }
}

impl Source for Notifications {
    fn payload<'a>(&'a self, job: &'a Job) -> PayloadFuture<'a> {
        Box::pin(async move {
            match self.push_payload(job).await {
                Ok(payload) => payload,
                Err(e) => {
                    tracing::error!(error = %e, message = %job.message_id, "checking a push failed; it is not sent");
                    None
                }
            }
        })
    }
}
