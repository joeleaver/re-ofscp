//! The guest actors that applied writes named (docs/decisions/0032,
//! *Writes that land late*).
//!
//! A write that stores an actor declares it ([`super::Ql::actor`]). Once
//! the database has applied such a write, the guest actors it named are
//! noted here, in the task that ran the round trip, so a caller cancelled
//! mid-write cannot skip the note. The guest upgrade's fence takes them
//! ([`Named::take`]) and re-keys any whose guest has been claimed or merged
//! meanwhile. Because the note is made after the write was applied, the
//! fence's look-up of the guest's upgrade always comes after the write:
//! either the upgrade had not begun when the write landed (and its own
//! passes re-key the row), or the fence finds it and runs a pass after the
//! write.
//!
//! The notes live in memory. Notes taken are handed out as a [`Taken`],
//! which puts back whatever was not handled when it is dropped, so a fence
//! stopped part-way (at shutdown) loses none of them; the shutdown then
//! drains the fence once more. What a crash loses, and a write applied
//! after its round trip failed (noted before it lands), is covered by the
//! upgrade's watch, which re-keys every upgraded guest at growing
//! intervals for good (`upgrade/watch.rs`, docs/decisions/0032).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

/// Guest actors (canonical, or local handles) named by applied writes and
/// not yet taken. A set: a guest named by many writes is one note.
#[derive(Debug, Default)]
pub struct Named {
    held: Mutex<BTreeSet<String>>,
    /// Woken when a note is added.
    added: Notify,
}

impl Named {
    fn lock(&self) -> MutexGuard<'_, BTreeSet<String>> {
        // Nothing panics while holding it.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Note `names`, stored by an applied write. Never dropped: a dropped
    /// note would leave its write unfenced. The set is bounded by the
    /// guests that write between two batches of the fence.
    pub fn note(&self, names: &[String]) {
        if names.is_empty() {
            return;
        }
        self.lock().extend(names.iter().cloned());
        self.added.notify_one();
    }

    /// Take up to `limit` notes. Dropped before [`Taken::handled`], they
    /// are put back.
    pub fn take(self: &Arc<Self>, limit: usize) -> Taken {
        let mut held = self.lock();
        let mut out = Vec::with_capacity(limit.min(held.len()));
        while out.len() < limit {
            match held.pop_first() {
                Some(n) => out.push(n),
                None => break,
            }
        }
        Taken {
            from: self.clone(),
            names: out,
        }
    }

    /// Put back notes taken but not handled (the fence's look-up failed).
    pub fn put_back(&self, names: Vec<String>) {
        if names.is_empty() {
            return;
        }
        self.lock().extend(names);
        self.added.notify_one();
    }

    /// Whether no note waits.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Wait until a note is added (at once if one was added since the last
    /// wait returned).
    pub async fn added(&self) {
        self.added.notified().await;
    }
}

/// Notes taken ([`Named::take`]): put back when dropped, but for those
/// marked handled.
#[derive(Debug)]
pub struct Taken {
    from: Arc<Named>,
    names: Vec<String>,
}

impl Taken {
    /// The notes taken.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Whether none was taken.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Every note was handled: none is put back.
    pub fn handled(mut self) {
        self.names.clear();
    }

    /// Only `unhandled` (canonical actors or local handles) remain to be
    /// put back.
    pub fn unhandled(mut self, unhandled: Vec<String>) {
        self.names = unhandled;
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.from.put_back(std::mem::take(&mut self.names));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn notes_are_deduplicated_taken_in_batches_and_put_back() {
        let n = Arc::new(Named::default());
        n.note(&names(&["guest_b@p", "guest_a@p", "guest_b@p"]));
        n.note(&names(&["guest_c@p"]));
        let taken = n.take(2);
        assert_eq!(taken.names(), names(&["guest_a@p", "guest_b@p"]));
        taken.unhandled(names(&["guest_a@p"]));
        let taken = n.take(10);
        assert_eq!(taken.names(), names(&["guest_a@p", "guest_c@p"]));
        taken.handled();
        assert!(n.is_empty());
    }

    #[test]
    fn notes_taken_and_dropped_unhandled_are_put_back() {
        let n = Arc::new(Named::default());
        n.note(&names(&["guest_a@p", "guest_b@p"]));
        // A fence stopped part-way drops what it took.
        drop(n.take(10));
        assert_eq!(n.take(10).names(), names(&["guest_a@p", "guest_b@p"]));
    }

    #[tokio::test]
    async fn a_note_made_before_the_wait_still_wakes_it() {
        let n = Named::default();
        n.note(&names(&["guest_a@p"]));
        tokio::time::timeout(std::time::Duration::from_secs(5), n.added())
            .await
            .unwrap();
    }
}
