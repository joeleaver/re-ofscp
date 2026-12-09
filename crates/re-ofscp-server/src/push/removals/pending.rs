//! The removals waiting to be tried again, and when each is due: no I/O,
//! so that what is kept, skipped, retried and given up on is tested alone.

use std::collections::HashMap;
use std::time::Duration;

use ofscp_core::Actor;
use tokio::time::Instant;

use crate::push::store::StoredSubscription;

/// How many removals are kept, and how they are tried.
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// Most removals kept at once; one more is refused.
    pub capacity: usize,
    /// Tries at a removal, the first included, before it is given up.
    pub attempts: u32,
    /// The wait after the first failure; it doubles after each.
    pub first_wait: Duration,
    /// The longest wait.
    pub max_wait: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            capacity: 4096,
            attempts: 10,
            first_wait: Duration::from_secs(1),
            max_wait: Duration::from_secs(60),
        }
    }
}

/// What a removal deletes.
#[derive(Debug, Clone)]
pub enum Target {
    /// This row, unless it was subscribed again since it was read (`rev`).
    Row(StoredSubscription),
    /// `owner`'s rows made with the revoked device key `key_id`, or with
    /// any key (`None`: every key of the account stopped verifying), as of
    /// `at_ms` (unix milliseconds).
    Revoked {
        owner: Actor,
        key_id: Option<String>,
        at_ms: i64,
    },
}

impl Target {
    fn id(&self) -> Id {
        match self {
            Self::Row(s) => Id::Row(s.key.clone()),
            Self::Revoked { owner, key_id, .. } => Id::Revoked(owner.to_string(), key_id.clone()),
        }
    }

    /// Whether `sub` is one of the rows this removes. A row of a revoked
    /// key is dead whenever it is read. Once every key of an account
    /// stopped verifying, a row read by the `first` try is one of those
    /// keys' (the try comes as the revocation is announced); a later try
    /// takes only rows last subscribed no later than the revocation, as
    /// the user may have signed in and subscribed again since.
    pub fn covers(&self, sub: &StoredSubscription, first: bool) -> bool {
        match self {
            Self::Row(s) => s.key == sub.key && s.rev == sub.rev,
            Self::Revoked {
                owner,
                key_id,
                at_ms,
            } => {
                sub.owner == owner.to_string()
                    && match key_id {
                        Some(k) => *k == sub.key_id,
                        None => first || sub.updated_at() <= *at_ms,
                    }
            }
        }
    }

    /// Whether this and `other` remove the same rows.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Row(a), Self::Row(b)) => a.rev == b.rev,
            (Self::Revoked { at_ms: a, .. }, Self::Revoked { at_ms: b, .. }) => a == b,
            _ => false,
        }
    }
}

/// Which removal: one per endpoint, and one per revoked key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Id {
    /// The endpoint's hash.
    Row(String),
    /// The owner and the key (`None`: all of them).
    Revoked(String, Option<String>),
}

struct Entry {
    target: Target,
    /// Tries that failed.
    failures: u32,
    /// When the next try is due.
    due: Instant,
    /// Which [`Target`] this is: an entry replaced while it is tried is
    /// not settled by that try.
    generation: u64,
}

/// What [`Pending::add`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// It is kept.
    New,
    /// The same removal was kept already.
    Kept,
    /// There is no room for it.
    Full,
    /// Removals have stopped.
    Stopped,
}

/// One try to make.
#[derive(Debug, Clone)]
pub struct Try {
    pub target: Target,
    /// Whether no try at it was made before.
    pub first: bool,
    id: Id,
    generation: u64,
}

/// What [`Pending::settle`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// It succeeded, and the removal is done.
    Done,
    /// It failed, and is tried again later.
    Again,
    /// It failed as often as it may: it is dropped.
    GaveUp,
    /// The removal was replaced or dropped while it was tried.
    Stale,
}

/// The removals not yet done.
pub struct Pending {
    bounds: Bounds,
    entries: HashMap<Id, Entry>,
    generations: u64,
    stopped: bool,
}

impl Pending {
    pub fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            entries: HashMap::new(),
            generations: 0,
            stopped: false,
        }
    }

    /// Keep `target`, which failed `failures` times so far, at `now`. A
    /// removal of the same rows already kept stays as it is; one of the
    /// same endpoint or key that is not (the row was subscribed again and
    /// found dead again) takes its place.
    pub fn add(&mut self, target: Target, failures: u32, now: Instant) -> Added {
        if self.stopped {
            return Added::Stopped;
        }
        let id = target.id();
        match self.entries.get(&id) {
            Some(e) if e.target.same(&target) => return Added::Kept,
            Some(_) => {}
            None if self.entries.len() >= self.bounds.capacity => return Added::Full,
            None => {}
        }
        self.generations += 1;
        let entry = Entry {
            target,
            failures,
            due: now + wait(failures, &self.bounds),
            generation: self.generations,
        };
        self.entries.insert(id, entry);
        Added::New
    }

    /// Whether a kept removal covers `sub`.
    pub fn skips(&self, sub: &StoredSubscription) -> bool {
        let owner = &sub.owner;
        [
            Id::Row(sub.key.clone()),
            Id::Revoked(owner.clone(), Some(sub.key_id.clone())),
            Id::Revoked(owner.clone(), None),
        ]
        .iter()
        .filter_map(|id| self.entries.get(id))
        .any(|e| e.target.covers(sub, false))
    }

    /// The removals due at `now`. They stay kept, and skipped, until
    /// settled.
    pub fn take_due(&mut self, now: Instant) -> Vec<Try> {
        self.entries
            .iter_mut()
            .filter(|(_, e)| e.due <= now)
            .map(|(id, e)| {
                // Not due again unless it is settled as failed.
                e.due = now + self.bounds.max_wait;
                Try {
                    target: e.target.clone(),
                    first: e.failures == 0,
                    id: id.clone(),
                    generation: e.generation,
                }
            })
            .collect()
    }

    /// When the next removal is due, if any is kept.
    pub fn next_due(&self) -> Option<Instant> {
        self.entries.values().map(|e| e.due).min()
    }

    /// `t` was tried at `now`, and succeeded if `ok`.
    pub fn settle(&mut self, t: &Try, ok: bool, now: Instant) -> Settled {
        let Some(e) = self.entries.get_mut(&t.id) else {
            return Settled::Stale;
        };
        if e.generation != t.generation {
            return Settled::Stale;
        }
        if ok {
            self.entries.remove(&t.id);
            return Settled::Done;
        }
        e.failures = e.failures.saturating_add(1);
        if e.failures >= self.bounds.attempts {
            self.entries.remove(&t.id);
            return Settled::GaveUp;
        }
        e.due = now + wait(e.failures, &self.bounds);
        Settled::Again
    }

    /// Drop every removal and refuse any from now on; how many were kept.
    pub fn stop(&mut self) -> usize {
        self.stopped = true;
        let dropped = self.entries.len();
        self.entries.clear();
        dropped
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// How long to wait before the next try at a removal that failed
/// `failures` times: none before the first, then
/// [`Bounds::first_wait`], doubling up to [`Bounds::max_wait`].
pub fn wait(failures: u32, bounds: &Bounds) -> Duration {
    match failures {
        0 => Duration::ZERO,
        n => bounds
            .first_wait
            .saturating_mul(1 << (n - 1).min(20))
            .min(bounds.max_wait),
    }
}
