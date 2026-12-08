//! The one live call machine of a provider that hosts calls (§9; 0028,
//! *Structure*).
//!
//! [`CallBook`] is the lock around [`Calls`]. The groups layer reads a
//! `call` channel's summary from it (§9.6) and tells it a channel's new
//! `callLimit`; the call hub (`hub.rs`) runs every machine step under it.
//! The lock is a plain mutex held only for synchronous work (a machine step
//! and the deliveries it causes), never across an `.await`.

use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};

use ofscp_core::LocalId;
use ofscp_core::wire::CallSummary;

use super::{Calls, Policy};

/// The live calls, behind their one lock.
#[derive(Debug)]
pub struct CallBook {
    calls: Mutex<Calls>,
}

impl CallBook {
    /// An empty book whose machine follows `policy`.
    pub fn new(policy: Policy) -> Self {
        Self {
            calls: Mutex::new(Calls::new(policy)),
        }
    }

    /// The machine, locked. A panic while it was held leaves no half-made
    /// change behind (each step decides before it mutates), so a poisoned
    /// lock is taken over rather than failing every later call.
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

    /// Record a channel's new `callLimit` for its live call, if it has one
    /// (§9.6).
    pub fn set_call_limit(&self, group_id: &str, channel_id: &str, limit: Option<NonZeroU32>) {
        if let (Ok(g), Ok(c)) = (LocalId::new(group_id), LocalId::new(channel_id)) {
            self.lock().set_call_limit(&g, &c, limit);
        }
    }
}
