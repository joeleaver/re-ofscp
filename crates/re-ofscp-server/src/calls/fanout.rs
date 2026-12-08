//! Delivering channel call events to the channel's subscribers (§9.8;
//! 0028, *Audience*).
//!
//! The participants of a call get its events at once, under the call lock
//! (`hub.rs`). The channel's other subscribers get them here, on one
//! worker, in the order the steps happened. Each event goes only to the
//! subscribers who can read the channel now, read afresh
//! ([`crate::ws::Hub::channel_readers`], as for message events: decision
//! 0010, "The window between a commit and its hold"); if that read fails,
//! the event goes to no subscriber (fail closed, logged). Call events have
//! no cursor and are never replayed (§9.8), so a subscriber that misses one
//! reads the channel's summary or the call snapshot instead.
//!
//! A connection that is a participant of the call when the worker delivers
//! is skipped too, so a subscriber that joined since never receives an
//! event older than its own `call.joined` after it.
//!
//! The queue holds at most [`FANOUT_QUEUE`] events. The worker awaits a
//! database read for each, so a slow database must not grow it without
//! bound. Queueing never waits (it runs under the call lock): an event that
//! finds the queue full is dropped for the subscribers only, with a
//! warning. The participants already have it, and a subscriber that misses
//! one re-reads the summary or the snapshot, as above.

use std::collections::HashSet;
use std::sync::{Arc, Weak};

use ofscp_core::LocalId;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

use super::hub::CallHub;
use crate::ws::ConnId;

/// Channel-call events waiting for the fan-out worker, at most.
pub const FANOUT_QUEUE: usize = 4_096;

/// The sending end of the fan-out queue, bounded at [`FANOUT_QUEUE`].
#[derive(Debug)]
pub struct FanOutQueue(mpsc::Sender<FanOut>);

impl FanOutQueue {
    /// A queue and the receiving end its worker reads.
    pub fn new() -> (Self, mpsc::Receiver<FanOut>) {
        Self::with_capacity(FANOUT_QUEUE)
    }

    fn with_capacity(capacity: usize) -> (Self, mpsc::Receiver<FanOut>) {
        let (tx, rx) = mpsc::channel(capacity);
        (Self(tx), rx)
    }

    /// Queue `job` without waiting. `false` if it was dropped: the queue is
    /// full (logged as a warning) or the worker is gone, which happens only
    /// while the hub is being dropped.
    pub fn push(&self, job: FanOut) -> bool {
        match self.0.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(job)) => {
                tracing::warn!(
                    channel = job.channel_id.as_str(),
                    kind = job.kind,
                    "the call fan-out queue is full; event not sent to subscribers"
                );
                false
            }
            Err(TrySendError::Closed(_)) => {
                tracing::debug!("call fan-out worker gone; event not sent to subscribers");
                false
            }
        }
    }
}

/// One channel event for the channel's subscribers.
#[derive(Debug)]
pub struct FanOut {
    /// The group.
    pub group_id: LocalId,
    /// The `call` channel.
    pub channel_id: LocalId,
    /// The call it is about, whose participants are skipped.
    pub call: Option<LocalId>,
    /// The event type, for the subscriptions' `include` filters.
    pub kind: String,
    /// The encoded event.
    pub text: Arc<str>,
    /// The connections that already got it.
    pub skip: Vec<ConnId>,
}

/// Deliver `jobs` in order until the hub is gone.
pub async fn run(hub: Weak<CallHub>, mut jobs: mpsc::Receiver<FanOut>) {
    while let Some(job) = jobs.recv().await {
        let Some(hub) = hub.upgrade() else {
            return;
        };
        deliver(&hub, job).await;
    }
}

async fn deliver(hub: &CallHub, job: FanOut) {
    let Some(ws) = hub.ws() else {
        return;
    };
    let (group_id, channel_id) = (job.group_id.as_str(), job.channel_id.as_str());
    let readers = match ws.channel_readers(&hub.groups, group_id, channel_id).await {
        Ok(readers) => readers,
        Err(e) => {
            tracing::warn!(
                error = %e,
                channel = channel_id,
                "access check for a call event failed; delivering to no subscriber"
            );
            return;
        }
    };
    if readers.is_empty() {
        return;
    }
    // Held across the delivery, so no join can slip between reading the
    // participants and delivering (lock order: book, then registry).
    let calls = hub.book().lock();
    let mut skip: HashSet<ConnId> = job.skip.into_iter().collect();
    if let Some(call) = &job.call {
        skip.extend(calls.bound_conns(call));
    }
    ws.registry().publish_to(
        channel_id,
        &job.kind,
        &job.text,
        |id| readers.contains(&id) && !skip.contains(&id),
        None,
    );
    drop(calls);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(n: usize) -> FanOut {
        FanOut {
            group_id: LocalId::new("g").unwrap(),
            channel_id: LocalId::new("c").unwrap(),
            call: None,
            kind: "call.participant".to_owned(),
            text: Arc::from(n.to_string()),
            skip: Vec::new(),
        }
    }

    /// The hub's queue is bounded at `FANOUT_QUEUE`, and a push past it is
    /// refused at once rather than waiting or growing the queue.
    #[test]
    fn the_queue_is_bounded_and_drops_past_it() {
        let (queue, mut rx) = FanOutQueue::new();
        assert_eq!(rx.max_capacity(), FANOUT_QUEUE);
        for n in 0..FANOUT_QUEUE {
            assert!(queue.push(job(n)), "{n} fits");
        }
        assert!(!queue.push(job(FANOUT_QUEUE)), "past the bound is dropped");
        assert_eq!(rx.len(), FANOUT_QUEUE);
        // The queued ones keep their order; the dropped one is not among them.
        assert_eq!(&*rx.try_recv().unwrap().text, "0");
        assert!(queue.push(job(FANOUT_QUEUE + 1)), "room again once drained");
        let rest: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|j| j.text.to_string())
            .collect();
        assert_eq!(rest.len(), FANOUT_QUEUE);
        assert!(!rest.contains(&FANOUT_QUEUE.to_string()));
        assert_eq!(rest.last(), Some(&(FANOUT_QUEUE + 1).to_string()));
    }

    #[test]
    fn a_gone_worker_drops_without_waiting() {
        let (queue, rx) = FanOutQueue::with_capacity(1);
        drop(rx);
        assert!(!queue.push(job(0)));
    }
}
