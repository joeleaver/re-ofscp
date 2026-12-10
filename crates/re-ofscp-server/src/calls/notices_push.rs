//! What a direct call's pushes say, and whether each may be sent now
//! (§10.3 *Calls*, *Re-check before sending*): [`RingNotices`] as Web
//! Push's [`Source`] for the kinds `call`, `callEnded` and `missedCall`.
//!
//! Read again before every attempt, retries included:
//!
//! - **ring push** (`call`): the call still rings, the caller's DM would
//!   still be delivered to the callee as an accepted conversation's, and
//!   (per subscription, last) the subscription's device key has no live
//!   connection here, which gets `call.ring` instead. Its `TTL` is what is
//!   left of the ring.
//! - **ring-ended push** (`callEnded`): the ring ended, and (per
//!   subscription) that subscription was sent the ring push. No DM check:
//!   it tells those devices nothing the ring push did not, and it stops
//!   them ringing.
//! - **missed-call push** (`missedCall`): the ring ended `missed` or
//!   `cancelled`, its `missedCall` entry still exists, the caller's DM
//!   would still be delivered, and the callee has no live connection.
//!
//! In every case [`Push`](crate::push::Push) also checks that the account
//! is active and the subscription and its device key still stand. A push
//! about a ring the ledger has forgotten is not sent.

use ofscp_core::LocalId;
use ofscp_core::wire::{PushData, PushKind, PushPayload};
use serde_json::Map;
use tokio::time::Instant;

use super::events::RingOutcome;
use super::notices::{Ring, RingNotices};
use crate::push::{CALL_ENDED_KIND, CALL_KIND, Job, MISSED_CALL_KIND, PayloadFuture, Source};

impl RingNotices {
    /// The ring `job` is about, if it is remembered and rang `job.owner`.
    fn ring_of(&self, job: &Job) -> Option<(LocalId, Ring)> {
        let call = LocalId::new(&job.message_id).ok()?;
        let ring = self.ring(&call)?;
        (ring.callee == job.owner && ring.dm_id.as_str() == job.channel_id).then_some((call, ring))
    }

    /// What `job`'s push says now, or `None` if it is not to be sent
    /// (module docs).
    async fn call_payload(&self, job: &Job) -> Option<PushPayload> {
        let (call, ring) = self.ring_of(job)?;
        let caller = crate::push::preview::name(&ring.caller, &self.home);
        let (kind, title, body, tag) = match job.kind {
            CALL_KIND => {
                if !ringing(&ring) || !self.would_deliver(&ring).await {
                    return None;
                }
                let body = if ring.video {
                    "Video call"
                } else {
                    "Voice call"
                };
                (PushKind::Call, format!("Call from {caller}"), body, "call")
            }
            CALL_ENDED_KIND => {
                let outcome = ring.outcome?;
                let body = match outcome {
                    RingOutcome::Answered => "Answered on another device",
                    RingOutcome::Declined => "Declined",
                    RingOutcome::Cancelled => "Cancelled by the caller",
                    RingOutcome::Missed => "Not answered",
                };
                (
                    PushKind::CallEnded,
                    format!("Call from {caller}"),
                    body,
                    "call",
                )
            }
            MISSED_CALL_KIND => {
                if !ring.outcome.is_some_and(RingOutcome::is_missed_call) {
                    return None;
                }
                let entry = ring.entry.as_deref()?;
                match self.feed.has_entry(&ring.callee, entry).await {
                    Ok(true) => {}
                    Ok(false) => return None,
                    Err(e) => {
                        tracing::error!(error = %e, "reading a missedCall entry failed; its push is not sent");
                        return None;
                    }
                }
                // Read after the entry, so nothing read before the callee
                // blocked the caller or connected is sent after it.
                if !self.would_deliver(&ring).await || self.is_online(&ring.callee) {
                    return None;
                }
                let body = if ring.video {
                    "Missed video call"
                } else {
                    "Missed voice call"
                };
                (
                    PushKind::MissedCall,
                    format!("Missed call from {caller}"),
                    body,
                    "dm",
                )
            }
            _ => return None,
        };
        let tag = if tag == "call" {
            format!("call:{call}")
        } else {
            format!("dm:{}", ring.dm_id)
        };
        let reason = (kind == PushKind::CallEnded)
            .then(|| ring.outcome.map(reason))
            .flatten();
        let video = (kind != PushKind::CallEnded).then_some(ring.video);
        Some(PushPayload {
            title,
            body: body.to_owned(),
            tag,
            data: PushData {
                kind,
                group_id: None,
                channel_id: None,
                message_id: None,
                dm_id: Some(ring.dm_id),
                call_id: Some(call),
                video,
                reason,
                extra: Map::new(),
            },
        })
    }
}

/// Whether `ring` still rings.
fn ringing(ring: &Ring) -> bool {
    ring.outcome.is_none() && Instant::now() < ring.until
}

/// A ring-ended push's `data.reason` (§10.3): the `call.ended` reason, or
/// `answered`.
fn reason(outcome: RingOutcome) -> String {
    match outcome {
        RingOutcome::Answered => "answered",
        RingOutcome::Declined => "declined",
        RingOutcome::Cancelled => "cancelled",
        RingOutcome::Missed => "missed",
    }
    .to_owned()
}

impl Source for RingNotices {
    fn payload<'a>(&'a self, job: &'a Job) -> PayloadFuture<'a> {
        Box::pin(self.call_payload(job))
    }

    fn admits(&self, job: &Job, subscription: &str, key_id: &str) -> bool {
        let Some((_, ring)) = self.ring_of(job) else {
            return false;
        };
        match job.kind {
            // A device connected here gets `call.ring` instead (§9.7).
            CALL_KIND => {
                ringing(&ring)
                    && !self
                        .ws
                        .upgrade()
                        .is_some_and(|ws| ws.registry().is_key_online(&ring.callee, key_id))
            }
            CALL_ENDED_KIND => ring.rung.contains(subscription),
            MISSED_CALL_KIND => true,
            _ => false,
        }
    }

    fn sent(&self, job: &Job, subscription: &str) {
        if job.kind != CALL_KIND {
            return;
        }
        if let Some((call, _)) = self.ring_of(job) {
            self.update(&call, |ring| {
                ring.rung.insert(subscription.to_owned());
            });
        }
    }

    fn ttl(&self, job: &Job) -> Option<u64> {
        let (_, ring) = self.ring_of(job)?;
        match job.kind {
            // No longer than the ring (§9.7): what is left of it.
            CALL_KIND => Some(
                ring.until
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .max(1),
            ),
            // A ring push lives no longer than this.
            CALL_ENDED_KIND => Some(ring.rings_for.as_secs().max(1)),
            _ => None,
        }
    }
}
