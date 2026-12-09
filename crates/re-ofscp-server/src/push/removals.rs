//! Deleting dead subscriptions, and trying again when that fails
//! (docs/decisions/0024, *Dead subscriptions*).
//!
//! A subscription is dead when its push service answers `404` or `410`, or
//! when its device key is revoked. Its row is deleted at once. If that
//! fails (the database is unavailable, a write conflicted), the removal is
//! kept here and tried again with a growing wait, and meanwhile delivery
//! sends nothing to the row ([`Removals::skips`]). A revoked key's rows are
//! removed the same way ([`Removals::revoked`]).
//!
//! A removal deletes a row only if it is still the one found dead (`rev`):
//! one subscribed again meanwhile is left alone, is not skipped, and ends
//! the removal. Only this process knows of a pending removal; the database
//! stays the truth. One given up on, refused for want of room or dropped at
//! shutdown leaves its row behind: a dead endpoint answers `410` to the
//! next push and the cycle starts again, and a revoked key's row is never
//! sent to, since every attempt looks the key up.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::future::join_all;
use ofscp_core::Actor;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::store::{StoredSubscription, SubscriptionStore, class};

mod pending;

use self::pending::{Added, Pending, Settled, Try};
pub use self::pending::{Bounds, Target};

/// Removals of dead subscriptions, and the task that retries them.
pub struct Removals {
    store: Arc<SubscriptionStore>,
    state: Mutex<State>,
    /// Told when a removal is added, or when they stop.
    wake: Notify,
}

struct State {
    pending: Pending,
    /// Whether the retrying task runs. It stops when nothing is pending.
    worker: bool,
}

impl std::fmt::Debug for Removals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Removals")
            .field("pending", &self.pending())
            .finish_non_exhaustive()
    }
}

impl Removals {
    /// Removals from `store`, within `bounds`.
    pub fn new(store: Arc<SubscriptionStore>, bounds: Bounds) -> Arc<Self> {
        Arc::new(Self {
            store,
            state: Mutex::new(State {
                pending: Pending::new(bounds),
                worker: false,
            }),
            wake: Notify::new(),
        })
    }

    /// Delete `sub`, found dead, unless it was subscribed again since it
    /// was read; if that fails, try again later and send it nothing
    /// meanwhile.
    pub async fn delete(self: &Arc<Self>, sub: &StoredSubscription) {
        if let Err(e) = self.store.delete(sub).await {
            tracing::warn!(
                error = class(&e),
                subscription = %sub.id,
                "deleting a dead push subscription failed; it is tried again"
            );
            self.keep(Target::Row(sub.clone()), 1);
        }
    }

    /// Delete `owner`'s subscriptions made with the device key `key_id`,
    /// or all of theirs, at `at_ms` (unix milliseconds) as the revocation
    /// took effect: in the background, and again later if that fails.
    pub fn revoked(self: &Arc<Self>, owner: Actor, key_id: Option<String>, at_ms: i64) {
        self.keep(
            Target::Revoked {
                owner,
                key_id,
                at_ms,
            },
            0,
        );
    }

    /// Whether `sub` is being removed: nothing is sent to it.
    pub fn skips(&self, sub: &StoredSubscription) -> bool {
        self.lock().pending.skips(sub)
    }

    /// Removals not finished.
    pub fn pending(&self) -> usize {
        self.lock().pending.len()
    }

    /// Drop every pending removal and refuse any from now on, at shutdown:
    /// their rows are left to the database (see the module docs).
    pub fn stop(&self) {
        let dropped = self.lock().pending.stop();
        self.wake.notify_one();
        if dropped > 0 {
            tracing::info!(dropped, "push subscription removals dropped at shutdown");
        }
    }

    /// The state. Nothing panics while holding it, so a poisoned lock
    /// still holds consistent state.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `target`, whose removal failed `failures` times so far, and
    /// see that the task runs.
    fn keep(self: &Arc<Self>, target: Target, failures: u32) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            tracing::error!("no runtime to remove push subscriptions on");
            return;
        };
        let mut s = self.lock();
        match s.pending.add(target, failures, Instant::now()) {
            Added::New => {}
            Added::Kept | Added::Stopped => return,
            Added::Full => {
                tracing::warn!(
                    "too many push subscription removals pending; this one is left to the next push"
                );
                return;
            }
        }
        if s.worker {
            drop(s);
            self.wake.notify_one();
        } else {
            s.worker = true;
            drop(s);
            rt.spawn(self.clone().work());
        }
    }

    /// Try each removal when it is due, until none is left.
    async fn work(self: Arc<Self>) {
        loop {
            let (tries, next) = {
                let mut s = self.lock();
                if s.pending.is_empty() {
                    s.worker = false;
                    return;
                }
                let tries = s.pending.take_due(Instant::now());
                (tries, s.pending.next_due())
            };
            if !tries.is_empty() {
                join_all(tries.into_iter().map(|t| self.attempt(t))).await;
                continue;
            }
            let due = async {
                match next {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = due => {}
                () = self.wake.notified() => {}
            }
        }
    }

    /// One try at `t`, and what came of it.
    async fn attempt(self: &Arc<Self>, t: Try) {
        let done = match &t.target {
            Target::Row(sub) => self.store.delete(sub).await,
            Target::Revoked { owner, .. } => self.remove_revoked(&t, owner).await,
        };
        if let Err(e) = &done {
            tracing::warn!(error = class(e), "removing a push subscription failed");
        }
        let settled = self.lock().pending.settle(&t, done.is_ok(), Instant::now());
        if settled == Settled::GaveUp {
            tracing::error!(
                "gave up removing a push subscription; it is removed when found dead again"
            );
        }
    }

    /// Delete the rows `t` covers, each on its own: one whose delete fails
    /// becomes a removal of its own.
    async fn remove_revoked(
        self: &Arc<Self>,
        t: &Try,
        owner: &Actor,
    ) -> Result<(), crate::db::DbError> {
        for sub in self.store.all_of(owner).await? {
            if t.target.covers(&sub, t.first) {
                self.delete(&sub).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "removals_tests.rs"]
mod tests;
