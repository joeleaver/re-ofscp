//! Pushes waiting to be sent (docs/decisions/0024, *Queueing*).
//!
//! [`Queue::offer`] never waits and never fails its caller: past a bound,
//! pushes are dropped instead and counted. Each user's pushes wait in their
//! own line of at most [`Limits::per_user`], whose oldest gives way to a
//! newer one; past [`Limits::total`] in all, a new push is dropped. At most
//! [`Limits::slots`] drainer tasks run, each taking one push of the user at
//! the front of the ready list; that user then goes to the back of it, so
//! users take turns and one's slow push service holds at most one slot. A
//! user is in at most one turn at a time.
//!
//! The queue is in memory: what it still holds when the process stops is
//! lost ([`Queue::flush`]).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

use super::Job;

/// The queue's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Drainer tasks that run at once.
    pub slots: usize,
    /// Most pushes that wait for one user.
    pub per_user: usize,
    /// Most pushes that wait in all.
    pub total: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            slots: super::DRAINERS,
            per_user: 16,
            total: 8192,
        }
    }
}

/// What a turn runs. It handles its own failures (logging them).
pub type Run = Arc<dyn Fn(Job) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// One user's queued pushes.
#[derive(Debug, Default)]
struct Line {
    jobs: VecDeque<Job>,
    /// Whether a turn holds it now (it is then not in `ready`).
    running: bool,
}

#[derive(Debug, Default)]
struct State {
    lines: HashMap<String, Line>,
    /// Users with queued pushes and no turn, in the order they take one.
    ready: VecDeque<String>,
    /// Pushes queued in `lines`.
    queued: usize,
    drainers: usize,
    /// Live [`Hold`]s.
    held: usize,
    /// Pushes dropped for want of room.
    dropped: u64,
}

impl State {
    /// How many more drainers to start now, counted as running.
    fn drainers_wanted(&mut self, limits: &Limits) -> usize {
        if self.held > 0 {
            return 0;
        }
        let n = limits
            .slots
            .saturating_sub(self.drainers)
            .min(self.ready.len());
        self.drainers += n;
        n
    }
}

struct Shared {
    limits: Limits,
    run: Run,
    state: Mutex<State>,
    /// Pushes queued or being sent.
    unfinished: watch::Sender<usize>,
}

impl Shared {
    /// The state. Nothing panics while holding it, so a poisoned lock
    /// still holds consistent state.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start `n` drainers, already counted in `drainers`.
    fn start(self: &Arc<Self>, n: usize) {
        if n == 0 {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.lock().drainers -= n;
            tracing::error!("no runtime to send pushes on");
            return;
        };
        for _ in 0..n {
            rt.spawn(drain(self.clone()));
        }
    }

    /// The next turn, or `None` (the calling drainer then stops, and is no
    /// longer counted) when no user is ready or the queue is held.
    fn take_turn(self: &Arc<Self>) -> Option<Turn> {
        let mut s = self.lock();
        loop {
            let next = if s.held > 0 {
                None
            } else {
                s.ready.pop_front()
            };
            let Some(user) = next else {
                s.drainers -= 1;
                return None;
            };
            // Every ready user has a line with a push in it; one without
            // is skipped.
            let job = s.lines.get_mut(&user).and_then(|line| {
                let job = line.jobs.pop_front();
                line.running = job.is_some();
                job
            });
            if let Some(job) = job {
                s.queued -= 1;
                return Some(Turn {
                    shared: self.clone(),
                    user,
                    job,
                });
            }
        }
    }
}

/// A user's turn: on drop (a panic's unwinding included) its push counts as
/// finished, and the user goes to the back of the ready list if more of
/// their pushes wait, or leaves the queue.
struct Turn {
    shared: Arc<Shared>,
    user: String,
    job: Job,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut s = self.shared.lock();
        let more = s.lines.get_mut(&self.user).is_some_and(|line| {
            line.running = false;
            !line.jobs.is_empty()
        });
        if more {
            s.ready.push_back(self.user.clone());
        } else {
            s.lines.remove(&self.user);
        }
        self.shared
            .unfinished
            .send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// A drainer's place among the running ones. Dropped by a panic, it gives
/// the place up and starts a replacement if pushes are waiting.
struct Drainer(Option<Arc<Shared>>);

impl Drop for Drainer {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            let n = {
                let mut s = shared.lock();
                s.drainers -= 1;
                s.drainers_wanted(&shared.limits)
            };
            shared.start(n);
        }
    }
}

/// Take turns until none is left.
async fn drain(shared: Arc<Shared>) {
    let mut place = Drainer(Some(shared.clone()));
    loop {
        let Some(turn) = shared.take_turn() else {
            // `take_turn` gave the place up.
            place.0 = None;
            return;
        };
        (shared.run)(turn.job.clone()).await;
    }
}

/// While one lives, no new turn starts; turns already running finish.
/// For tests that need pushes to stay queued.
pub struct Hold(Arc<Shared>);

impl Drop for Hold {
    fn drop(&mut self) {
        let n = {
            let mut s = self.0.lock();
            s.held -= 1;
            s.drainers_wanted(&self.0.limits)
        };
        self.0.start(n);
    }
}

/// The push queue.
pub struct Queue {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("limits", &self.shared.limits)
            .field("unfinished", &self.unfinished())
            .finish_non_exhaustive()
    }
}

impl Queue {
    /// A queue whose turns run `run`, within `limits`.
    pub fn new(run: Run, limits: Limits) -> Self {
        Self {
            shared: Arc::new(Shared {
                limits,
                run,
                state: Mutex::new(State::default()),
                unfinished: watch::Sender::new(0),
            }),
        }
    }

    /// Queue `job`, dropping a push if a bound is reached. Never waits.
    pub fn offer(&self, job: Job) {
        let shared = &self.shared;
        let mut s = shared.lock();
        let user = job.owner.to_string();
        let here = s.lines.get(&user).map_or(0, |l| l.jobs.len());
        // Over the user's bound, the new push replaces their oldest, so it
        // needs no room of its own.
        let replaces = here >= shared.limits.per_user.max(1);
        let mut added = 0;
        if !replaces && s.queued >= shared.limits.total {
            s.dropped += 1;
        } else {
            let line = s.lines.entry(user.clone()).or_default();
            line.jobs.push_back(job);
            if replaces {
                line.jobs.pop_front();
                s.dropped += 1;
            } else {
                let ready = here == 0 && !line.running;
                s.queued += 1;
                if ready {
                    s.ready.push_back(user);
                }
                added = 1;
            }
        }
        // Powers of two: a flood is reported without flooding the log.
        let report = (added == 0 && s.dropped.is_power_of_two()).then_some(s.dropped);
        shared.unfinished.send_modify(|n| *n += added);
        let n = s.drainers_wanted(&shared.limits);
        drop(s);
        shared.start(n);
        if let Some(dropped) = report {
            tracing::warn!(dropped, "push queue full; pushes are being dropped");
        }
    }

    /// Its bounds.
    pub fn limits(&self) -> Limits {
        self.shared.limits
    }

    /// Pushes queued or being sent.
    pub fn unfinished(&self) -> usize {
        *self.shared.unfinished.borrow()
    }

    /// Pushes dropped so far for want of room.
    pub fn dropped(&self) -> u64 {
        self.shared.lock().dropped
    }

    /// Start no new turn until the returned [`Hold`] is dropped.
    pub fn hold(&self) -> Hold {
        self.shared.lock().held += 1;
        Hold(self.shared.clone())
    }

    /// Wait until every push offered so far, and any offered meanwhile, has
    /// been sent, given up on or dropped.
    pub async fn flush(&self) {
        let mut idle = self.shared.unfinished.subscribe();
        // `Err` only once the sender is gone, which `self` holds.
        let _ = idle.wait_for(|n| *n == 0).await;
    }
}

#[cfg(test)]
#[path = "queue_tests.rs"]
mod tests;
