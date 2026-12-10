//! Delivering channel call events to the channel's subscribers (§9.8;
//! 0028, *Audience*).
//!
//! The participants of a call get its events at once, under the call lock
//! (`hub.rs`). The channel's other subscribers get them here, on one
//! worker, in the order the steps happened. Each event goes only to the
//! subscribers who can read the channel now, read afresh
//! ([`crate::ws::Hub::channel_readers`], as for message events: decision
//! 0010, "The window between a commit and its hold").
//!
//! Call events have no cursor and are never replayed, and §9.8 gives a
//! connected client no way to learn it missed one: it re-reads the call
//! snapshot only after it connects or gets a `truncated` subscribe (§9.2).
//! So two rules hold for every event:
//!
//! * **Never older than the subscription.** Each job carries the
//!   registry's [`SubMark`], taken under the call lock as its step
//!   happened, and reaches only subscriptions made before it
//!   ([`Registry::publish_marked`]). A client that subscribed later, and
//!   may already have re-read a snapshot that includes the event, never
//!   receives it late, without what followed. (A subscription made before
//!   the event gets every later event too, in order, or is closed.)
//! * **Never silently missed.** An event that cannot be delivered closes,
//!   with `1013`, every connection it would have reached: the channel's
//!   subscriptions made before its mark whose `include` takes it, less the
//!   participants, who have it already or hold a newer snapshot
//!   ([`Registry::close_subscribers`]). They reconnect and re-read the
//!   channel's `call` summary or the snapshot, as a connection that falls
//!   behind is closed (`ws/registry.rs`). That happens when the queue is
//!   full ([`FanOutQueue::offer`]), or when the access read fails or never
//!   settles (the group kept changing through every attempt): the
//!   event cannot be delivered to anyone safely then (fail closed), and
//!   closing tells no one anything about the channel.
//!
//! A connection that is a participant of the call when the worker delivers
//! is skipped too: its `call.joined` acknowledgement carried a snapshot at
//! least as new as the event. So is one that was sent a snapshot of the
//! channel's call after the event and has since left it again
//! ([`Snapshots`]): the event is in that snapshot, and the events it got as
//! a participant are skipped for it, so the late one would rewind it.
//!
//! The queue holds at most [`FANOUT_QUEUE`] events. The worker awaits a
//! database read for each, so a slow database must not grow it without
//! bound. Queueing never waits (it runs under the call lock).
//!
//! The one exception to "never silently missed" is an event queued after
//! the worker has gone, which happens only while the hub is dropped, as
//! the process shuts down and its connections go with it.

use std::collections::HashSet;
use std::sync::{Arc, Weak};

use ofscp_core::LocalId;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};

use super::hub::CallHub;
use super::snapshots::Snapshots;
use super::state::Calls;
use crate::db::DbError;
use crate::ws::protocol::{Close, close};
use crate::ws::{ConnId, Registry, SubMark};

/// Channel-call events waiting for the fan-out worker, at most.
pub const FANOUT_QUEUE: usize = 4_096;

/// The sending end of the fan-out queue, bounded at [`FANOUT_QUEUE`].
#[derive(Debug)]
pub struct FanOutQueue {
    jobs: mpsc::Sender<FanOut>,
    /// How many [`FanOutHold`]s live; the worker starts no job while any
    /// does.
    held: Arc<watch::Sender<usize>>,
}

impl FanOutQueue {
    /// A queue and the receiving end its worker reads.
    pub fn new() -> (Self, mpsc::Receiver<FanOut>) {
        Self::with_capacity(FANOUT_QUEUE)
    }

    fn with_capacity(capacity: usize) -> (Self, mpsc::Receiver<FanOut>) {
        let (jobs, rx) = mpsc::channel(capacity);
        let (held, _) = watch::channel(0);
        let held = Arc::new(held);
        (Self { jobs, held }, rx)
    }

    /// What the worker watches to know whether it may start a job
    /// ([`run`]).
    pub fn holds(&self) -> watch::Receiver<usize> {
        self.held.subscribe()
    }

    /// Start no job until the returned [`FanOutHold`] is dropped; one
    /// already started finishes. Jobs keep queueing (up to the bound) as
    /// they would behind a slow access read, so a test can make the
    /// worker lag behind the steps of a call, as a slow database does in
    /// production. Nothing in the server takes one.
    pub fn hold(&self) -> FanOutHold {
        self.held.send_modify(|n| *n += 1);
        FanOutHold(self.held.clone())
    }

    /// Queue `job` without waiting. If the queue is full, close the
    /// connections it would have reached in `registry` instead.
    pub fn offer(&self, registry: &Registry, job: FanOut) {
        if let Pushed::Full(job) = self.push(job) {
            job.missed(
                registry,
                |id| job.skip.contains(&id),
                "call events backed up",
            );
        }
    }

    fn push(&self, job: FanOut) -> Pushed {
        match self.jobs.try_send(job) {
            Ok(()) => Pushed::Queued,
            Err(TrySendError::Full(job)) => {
                tracing::warn!(
                    channel = job.channel_id.as_str(),
                    kind = job.kind,
                    "the call fan-out queue is full; closing the channel's subscribers"
                );
                Pushed::Full(job)
            }
            Err(TrySendError::Closed(_)) => {
                tracing::debug!("call fan-out worker gone; event not sent to subscribers");
                Pushed::Gone
            }
        }
    }
}

/// What became of a job offered to the queue.
#[derive(Debug)]
enum Pushed {
    /// Queued for the worker.
    Queued,
    /// Refused: the queue is full. The job comes back so its subscribers
    /// can be closed.
    Full(FanOut),
    /// The worker is gone, which happens only while the hub is dropped.
    Gone,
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
    /// When it happened, among subscriptions: taken under the call lock
    /// with the step that caused it ([`Registry::mark`]).
    pub mark: SubMark,
    /// When it happened, among the channel events and the snapshots sent
    /// to connections ([`Snapshots::step`]).
    pub step: u64,
}

impl FanOut {
    /// The event could not be delivered: close the connections it would
    /// have reached, except those `spare` keeps.
    fn missed(&self, registry: &Registry, spare: impl Fn(ConnId) -> bool, why: &'static str) {
        registry.close_subscribers(
            self.channel_id.as_str(),
            &self.kind,
            self.mark,
            spare,
            Close::abandon(close::TRY_AGAIN, why),
        );
    }
}

/// While one lives, the fan-out worker starts no job
/// ([`FanOutQueue::hold`]). For tests that need the worker to lag.
#[derive(Debug)]
pub struct FanOutHold(Arc<watch::Sender<usize>>);

impl Drop for FanOutHold {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// Deliver `jobs` in order until the hub is gone, starting none while
/// `holds` counts a live [`FanOutHold`].
pub async fn run(
    hub: Weak<CallHub>,
    mut jobs: mpsc::Receiver<FanOut>,
    mut holds: watch::Receiver<usize>,
) {
    while let Some(job) = jobs.recv().await {
        // `Err` only once every sender is gone, and the queue (in the hub)
        // holds one: the hub is gone, which the upgrade below sees.
        let _ = holds.wait_for(|n| *n == 0).await;
        let Some(hub) = hub.upgrade() else {
            return;
        };
        deliver(&hub, job).await;
    }
}

/// Who may receive a job's event, from the channel access read.
#[derive(Debug, PartialEq, Eq)]
enum Access {
    /// No subscriber can read the channel: nothing to deliver.
    Nobody,
    /// These subscribers can.
    Readers(HashSet<ConnId>),
    /// Unknown (the read failed, or the group never settled), so the
    /// subscribers are closed rather than left to miss the event unaware.
    Unknown(String),
}

fn access(read: Result<Option<HashSet<ConnId>>, DbError>) -> Access {
    match read {
        Ok(Some(readers)) if readers.is_empty() => Access::Nobody,
        Ok(Some(readers)) => Access::Readers(readers),
        Ok(None) => Access::Unknown(
            "the group kept changing during the access check for a call event".to_owned(),
        ),
        Err(e) => Access::Unknown(format!("access check for a call event failed: {e}")),
    }
}

async fn deliver(hub: &CallHub, job: FanOut) {
    let Some(ws) = hub.ws() else {
        return;
    };
    let (group_id, channel_id) = (job.group_id.as_str(), job.channel_id.as_str());
    let readers = match access(ws.channel_readers(&hub.groups, group_id, channel_id).await) {
        Access::Nobody => {
            // Nothing to deliver, but the step is dealt with: the
            // snapshots that cover no later one can go (lock order: book,
            // then snapshots).
            let calls = hub.book().lock();
            hub.snapshots().delivered(job.step);
            drop(calls);
            return;
        }
        Access::Readers(readers) => Some(readers),
        Access::Unknown(why) => {
            tracing::warn!(
                channel = channel_id,
                "{why}; closing the channel's subscribers"
            );
            None
        }
    };
    // Held across the delivery, so no join can slip between reading the
    // participants and delivering (lock order: book, snapshots, then
    // registry).
    let calls = hub.book().lock();
    let mut snapshots = hub.snapshots();
    finish(
        ws.registry(),
        &calls,
        &mut snapshots,
        &job,
        readers.as_ref(),
    );
    drop(snapshots);
    drop(calls);
}

/// Deliver `job` to the subscribers among `readers` that are not
/// participants of its call in `calls` and whose snapshot in `snapshots`
/// does not cover it, or, when who may read the channel is unknown
/// (`None`), close every connection it would have reached.
fn finish(
    registry: &Registry,
    calls: &Calls,
    snapshots: &mut Snapshots,
    job: &FanOut,
    readers: Option<&HashSet<ConnId>>,
) {
    let mut skip: HashSet<ConnId> = job.skip.iter().copied().collect();
    if let Some(call) = &job.call {
        skip.extend(calls.bound_conns(call));
    }
    skip.extend(snapshots.covering(&job.channel_id, job.step));
    snapshots.delivered(job.step);
    match readers {
        Some(readers) => registry.publish_marked(
            job.channel_id.as_str(),
            &job.kind,
            &job.text,
            job.mark,
            |id| readers.contains(&id) && !skip.contains(&id),
        ),
        None => job.missed(
            registry,
            |id| skip.contains(&id),
            "call event audience unknown",
        ),
    }
}

#[cfg(test)]
#[path = "fanout_tests.rs"]
mod tests;
