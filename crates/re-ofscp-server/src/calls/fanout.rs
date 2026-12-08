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
//! The queue is unbounded: what feeds it is bounded upstream (each call
//! command is rate limited per actor and per connection, and a call holds
//! a capped number of participants).

use std::collections::HashSet;
use std::sync::{Arc, Weak};

use ofscp_core::LocalId;
use tokio::sync::mpsc;

use super::hub::CallHub;
use crate::ws::ConnId;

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
pub async fn run(hub: Weak<CallHub>, mut jobs: mpsc::UnboundedReceiver<FanOut>) {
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
