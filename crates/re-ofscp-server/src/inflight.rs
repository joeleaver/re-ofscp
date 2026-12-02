//! A cap on the work in flight per key, so that no one key can hold every
//! slot of a process-wide limit and starve everyone else. Work over its
//! key's cap fails at once rather than queueing.
//!
//! - Outbound requests, keyed by target group (registrable domain): a few
//!   hosts that stall every response until the timeout cannot hold all
//!   of the outbound slots (docs/decisions/0006).
//! - Group joins and other group changes, keyed by actor and by remote
//!   provider: one actor, or one provider minting actors, cannot hold all
//!   of `groups`' permits (docs/decisions/0026).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Work in flight per key.
#[derive(Debug)]
pub struct PerKey {
    counts: Mutex<HashMap<String, usize>>,
    cap: usize,
}

impl PerKey {
    /// At most `cap` (at least one) in flight per key.
    pub fn new(cap: usize) -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
            cap: cap.max(1),
        }
    }

    fn counts(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take a slot for `key`, or `None` when it already has `cap` in
    /// flight. The slot is released when the returned guard drops; it owns
    /// a handle to the table, so it can move into a spawned task.
    pub fn try_acquire(self: &Arc<Self>, key: String) -> Option<KeySlot> {
        let mut counts = self.counts();
        let count = counts.entry(key.clone()).or_insert(0);
        if *count >= self.cap {
            return None;
        }
        *count += 1;
        Some(KeySlot {
            owner: Arc::clone(self),
            key,
        })
    }

    /// In flight for `key`.
    #[cfg(test)]
    pub(crate) fn in_flight(&self, key: &str) -> usize {
        self.counts().get(key).copied().unwrap_or(0)
    }
}

/// One piece of work in flight for a key. Dropping it frees the slot; a
/// key with none left is forgotten, so the table holds only keys in use.
#[derive(Debug)]
pub struct KeySlot {
    owner: Arc<PerKey>,
    key: String,
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        let mut counts = self.owner.counts();
        if let Some(count) = counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cap_is_per_key_and_slots_are_released() {
        let t = Arc::new(PerKey::new(2));
        let a1 = t.try_acquire("a.example".to_owned()).unwrap();
        let _a2 = t.try_acquire("a.example".to_owned()).unwrap();
        assert!(t.try_acquire("a.example".to_owned()).is_none());
        let _b = t.try_acquire("b.example".to_owned()).unwrap();
        drop(a1);
        assert_eq!(t.in_flight("a.example"), 1);
        assert!(t.try_acquire("a.example".to_owned()).is_some());
    }

    #[test]
    fn idle_keys_are_forgotten() {
        let t = Arc::new(PerKey::new(1));
        drop(t.try_acquire("a.example".to_owned()));
        assert!(t.counts().is_empty());
    }
}
