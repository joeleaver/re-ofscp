//! The one live call machine of a provider that hosts calls (§9; 0028,
//! *Structure*).
//!
//! [`CallBook`] is the lock around [`Calls`]. The groups layer reads a
//! `call` channel's summary from it (§9.6) and tells it a channel's new
//! `callLimit`; the call hub (`hub.rs`) runs every machine step under it.
//! The lock is a plain mutex held only for synchronous work (a machine step
//! and the deliveries it causes), never across an `.await`.
//!
//! Beside it, the book keeps the `callLimit` changes reported while a join
//! or move was reading a channel (`call_limit.rs`). That has its own small
//! lock, always taken after the machine's when both are held, so a
//! [`LimitRead`] can let go of it from anywhere, even with the machine
//! locked.

use std::sync::{Mutex, MutexGuard, PoisonError};

use ofscp_core::LocalId;
use ofscp_core::wire::CallSummary;

use super::call_limit::{CallLimitAt, ChannelKey, PendingLimits};
use super::{Calls, Policy};

/// The live calls, behind their one lock.
#[derive(Debug)]
pub struct CallBook {
    calls: Mutex<Calls>,
    pending: Mutex<PendingLimits>,
}

impl CallBook {
    /// An empty book whose machine follows `policy`.
    pub fn new(policy: Policy) -> Self {
        Self {
            calls: Mutex::new(Calls::new(policy)),
            pending: Mutex::new(PendingLimits::default()),
        }
    }

    /// The machine, locked. A panic while it was held leaves its indexes
    /// consistent (each step decides before it mutates, and each mutation
    /// keeps the indexes in step), so a poisoned lock is taken over rather
    /// than failing every later call.
    pub fn lock(&self) -> MutexGuard<'_, Calls> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A `call` channel's live summary (§9.6): `inactive` with no call.
    /// Ids that are not local ids name no call.
    pub fn summary(&self, group_id: &str, channel_id: &str) -> CallSummary {
        match (LocalId::new(group_id), LocalId::new(channel_id)) {
            (Ok(g), Ok(c)) => self.lock().summary(&g, &c),
            _ => CallSummary::inactive(),
        }
    }

    /// Record a channel's `callLimit` as written in revision `at` (§9.6):
    /// for its live call, if it has one and has seen no newer revision, and
    /// for every join or move reading the channel right now.
    pub fn set_call_limit(&self, group_id: &str, channel_id: &str, at: CallLimitAt) {
        if let (Ok(g), Ok(c)) = (LocalId::new(group_id), LocalId::new(channel_id)) {
            let mut calls = self.lock();
            self.pending().record(&(g.clone(), c.clone()), at);
            calls.set_call_limit(&g, &c, at);
        }
    }

    /// About to read channel `channel_id` of `group_id` for a join or a
    /// move into it. Hold the result until the machine step that uses the
    /// limit read, and pass that limit through [`LimitRead::resolve`]
    /// there, under the machine's lock.
    pub fn read_limit(&self, group_id: &LocalId, channel_id: &LocalId) -> LimitRead<'_> {
        let key = (group_id.clone(), channel_id.clone());
        self.pending().register(&key);
        LimitRead { book: self, key }
    }

    fn pending(&self) -> MutexGuard<'_, PendingLimits> {
        // Each step on it is a single map update, complete or not begun.
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many channels have joins or moves reading them.
    #[cfg(test)]
    pub(super) fn channels_being_read(&self) -> usize {
        self.pending().channels()
    }
}

/// A join or move reading one channel's `callLimit` ([`CallBook::read_limit`]).
/// Dropping it ends the read, wherever that happens: after the machine
/// step, on a refusal, or when the request is abandoned at an `.await`.
#[derive(Debug)]
pub struct LimitRead<'a> {
    book: &'a CallBook,
    key: ChannelKey,
}

impl LimitRead<'_> {
    /// The limit to use, having read `read` from the channel: the newer of
    /// it and any change reported since this read began. Call it with the
    /// machine locked, so no report can come between this and the step.
    pub fn resolve(&self, read: CallLimitAt) -> CallLimitAt {
        self.book.pending().resolve(&self.key, read)
    }
}

impl Drop for LimitRead<'_> {
    fn drop(&mut self) {
        self.book.pending().release(&self.key);
    }
}
