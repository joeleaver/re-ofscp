//! Waiting for the backfill (`backfill.rs`; docs/decisions/0029
//! *Upgrading from PR 1 data*).
//!
//! Everything that reads an upload as a reference waits until
//! [`Media::backfill`] has run in this process. Two kinds of caller wait:
//!
//! - **Requests** ([`Media::ready`]: hosted checks, claims, releases) never
//!   wait long and never retry a failed run. They wait for a run in
//!   progress up to [`READY_WAIT`], and otherwise fail at once with
//!   [`DbError::Unavailable`], which answers `503`. The one run a request
//!   starts is the very first, before any has been tried (only where no
//!   startup task started one, as in tests).
//! - **Background tasks** ([`Media::run_backfill`]: the startup task in
//!   `main` and every sweeper pass) wait as long as the run takes, and are
//!   the ones that retry a failed run, once its backoff is up: a minute
//!   after the first failure, doubling with each further one up to
//!   [`RETRY_MAX_SECS`]. So a backfill that keeps failing costs a full
//!   scan of `Upload` a few times an hour, not one per request.
//!
//! A run whose caller is dropped part way (a request that went away) is
//! not counted as a failure: the next caller may start it again at once.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;

use super::Media;
use super::backfill::Backfilled;
use crate::db::DbError;

/// The longest a request waits for a backfill in progress.
pub const READY_WAIT: Duration = Duration::from_secs(5);

/// The backoff after a run's first failure, in seconds.
pub const RETRY_FIRST_SECS: i64 = 60;

/// The longest backoff, in seconds.
pub const RETRY_MAX_SECS: i64 = 16 * 60;

/// The backoff after `failures` (at least 1) failed runs in a row.
fn backoff_secs(failures: u32) -> i64 {
    let doublings = failures.saturating_sub(1).min(16);
    RETRY_FIRST_SECS
        .saturating_mul(1 << doublings)
        .min(RETRY_MAX_SECS)
}

/// Where the backfill stands in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Not run yet, or its last run failed: it may run from `retry_at`
    /// (unix seconds), after `failures` failures in a row.
    Pending { failures: u32, retry_at: i64 },
    /// A caller is running it, after `failures` failures in a row.
    Running { failures: u32 },
    /// It has run.
    Done,
}

/// The backfill's state, kept with [`Media`].
#[derive(Debug)]
pub struct Readiness {
    phase: watch::Sender<Phase>,
}

impl Default for Readiness {
    fn default() -> Self {
        Self {
            phase: watch::Sender::new(Phase::Pending {
                failures: 0,
                retry_at: i64::MIN,
            }),
        }
    }
}

/// Who is waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    Request,
    Background,
}

/// Puts a run whose caller was dropped part way back to pending,
/// uncounted.
struct RunGuard<'a> {
    phase: &'a watch::Sender<Phase>,
    failures: u32,
    finished: bool,
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.phase.send_replace(Phase::Pending {
                failures: self.failures,
                retry_at: i64::MIN,
            });
        }
    }
}

impl Media {
    /// Wait, briefly, until the backfill has run in this process (see the
    /// module docs). [`DbError::Unavailable`] if it has not run by then.
    pub async fn ready(&self) -> Result<(), DbError> {
        self.readiness
            .wait(Caller::Request, || self.now(), || self.backfill_logged())
            .await
    }

    /// Run the backfill if it has not run and its backoff is up, or wait
    /// for the run in progress however long it takes: for background
    /// tasks (see the module docs). [`DbError::Unavailable`] while a failed
    /// run's backoff lasts.
    pub async fn run_backfill(&self) -> Result<(), DbError> {
        self.readiness
            .wait(Caller::Background, || self.now(), || self.backfill_logged())
            .await
    }

    /// [`Media::backfill`], logging what it mended.
    async fn backfill_logged(&self) -> Result<(), DbError> {
        let done = self.backfill().await?;
        if done != Backfilled::default() {
            tracing::info!(
                uploads = done.uploads,
                reactions = done.reactions,
                "made uploads from media PR 1 whole"
            );
        }
        Ok(())
    }
}

impl Readiness {
    /// Wait as `caller` until `run` has succeeded once, starting it when
    /// this caller may (see the module docs). `now` is the clock, in unix
    /// seconds, that backoffs are measured on.
    async fn wait<N, R, Fut>(&self, caller: Caller, now: N, run: R) -> Result<(), DbError>
    where
        N: Fn() -> i64,
        R: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), DbError>>,
    {
        let deadline = tokio::time::Instant::now() + READY_WAIT;
        let mut changes = self.phase.subscribe();
        loop {
            let at = now();
            let mut taken_after = None;
            self.phase.send_if_modified(|p| match *p {
                Phase::Pending { failures, retry_at }
                    if at >= retry_at && (caller == Caller::Background || failures == 0) =>
                {
                    *p = Phase::Running { failures };
                    taken_after = Some(failures);
                    true
                }
                _ => false,
            });
            if let Some(failures) = taken_after {
                // The caller that takes the run waits for it whole, even a
                // request: there is no one else to finish it. In a server
                // that is never a request, as `main` takes the first run
                // before serving and only the background takes a retry.
                return self.run(failures, &now, run).await;
            }
            let seen = *changes.borrow_and_update();
            match seen {
                Phase::Done => return Ok(()),
                Phase::Pending { failures, retry_at } => {
                    let next = if retry_at == i64::MIN {
                        "the background tries again at once".to_owned()
                    } else {
                        format!("next try from {retry_at}")
                    };
                    return Err(DbError::Unavailable(format!(
                        "media backfill failed {failures} times; {next}"
                    )));
                }
                Phase::Running { .. } => {
                    let changed = match caller {
                        Caller::Background => changes.changed().await,
                        Caller::Request => tokio::time::timeout_at(deadline, changes.changed())
                            .await
                            .map_err(|_| {
                                DbError::Unavailable("media backfill still running".to_owned())
                            })?,
                    };
                    // The sender lives as long as `self`, so this cannot fail.
                    changed.map_err(|_| DbError::Unavailable("media closed".to_owned()))?;
                }
            }
        }
    }

    /// Run `run`, this caller having taken it from pending after
    /// `failures` failures in a row, and record how it went. The guard is
    /// in place before `run` is called, so even a panic in the call
    /// itself leaves the backfill pending.
    async fn run<N, R, Fut>(&self, failures: u32, now: &N, run: R) -> Result<(), DbError>
    where
        N: Fn() -> i64,
        R: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), DbError>>,
    {
        let mut guard = RunGuard {
            phase: &self.phase,
            failures,
            finished: false,
        };
        let outcome = run().await;
        guard.finished = true;
        match outcome {
            Ok(()) => {
                self.phase.send_replace(Phase::Done);
                Ok(())
            }
            Err(e) => {
                let failures = failures.saturating_add(1);
                let wait = backoff_secs(failures);
                tracing::warn!(
                    error = e.kind(),
                    failures,
                    retry_in_secs = wait,
                    "making uploads from media PR 1 whole failed"
                );
                self.phase.send_replace(Phase::Pending {
                    failures,
                    retry_at: now().saturating_add(wait),
                });
                Err(e)
            }
        }
    }
}

#[cfg(test)]
#[path = "ready_tests.rs"]
mod tests;
