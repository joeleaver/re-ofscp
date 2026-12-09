//! Holding off a worker that cannot start (docs/decisions/0039 *When
//! the worker cannot start*).
//!
//! A worker that cannot be started (no `/proc`, a sandbox that forbids
//! `exec`, a process limit) or cannot take its resource limits will fail
//! the same way for every video until the host changes. So the first
//! such failure begins an *outage*: the server logs it once, stops
//! starting workers, and tries one again only after [`RETRY_AFTER`].
//! Uploads go on meanwhile, with no poster frame. A worker that starts
//! and takes its limits ends the outage.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long an outage holds off workers before one is tried again.
pub const RETRY_AFTER: Duration = Duration::from_secs(300);

/// Whether workers are held off, and until when.
#[derive(Debug)]
pub(super) struct Outage {
    retry_after: Duration,
    /// The end of the hold-off, while there is an outage.
    until: Mutex<Option<Instant>>,
}

impl Outage {
    pub(super) fn new(retry_after: Duration) -> Self {
        Self {
            retry_after,
            until: Mutex::new(None),
        }
    }

    fn state(&self) -> MutexGuard<'_, Option<Instant>> {
        // The guarded value is a plain `Option<Instant>`: a panic while
        // it was held cannot have left it half-written.
        self.until.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a worker may be started now.
    pub(super) fn may_start(&self) -> bool {
        self.state().is_none_or(|until| Instant::now() >= until)
    }

    /// A worker could not start, or could not take its limits: hold off
    /// for [`Outage::retry_after`] from now. True when this begins an
    /// outage (the one failure worth logging loudly), false when a retry
    /// failed again.
    pub(super) fn failed(&self) -> bool {
        let mut until = self.state();
        let began = until.is_none();
        *until = Some(Instant::now() + self.retry_after);
        began
    }

    /// A worker started and took its limits. True when this ends an
    /// outage.
    pub(super) fn worked(&self) -> bool {
        self.state().take().is_some()
    }

    pub(super) fn retry_after(&self) -> Duration {
        self.retry_after
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_failure_begins_an_outage_and_a_success_ends_it() {
        let o = Outage::new(Duration::from_secs(3600));
        assert!(o.may_start());
        assert!(o.failed(), "the first failure begins it");
        assert!(!o.may_start(), "held off");
        assert!(!o.failed(), "a second failure is the same outage");
        assert!(o.worked(), "a success ends it");
        assert!(o.may_start());
        assert!(!o.worked(), "no outage to end");
    }

    #[test]
    fn a_worker_may_start_again_once_the_hold_off_is_over() {
        let o = Outage::new(Duration::ZERO);
        assert!(o.failed());
        assert!(o.may_start());
    }
}
