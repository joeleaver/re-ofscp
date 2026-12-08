//! When each connection next needs the clock (0028, *How it forwards*):
//! a timer queue, so a poll touches only the connections that are due,
//! not every connection the unit holds.
//!
//! Each session keeps at most one live entry: its earliest. A later
//! deadline replaces nothing, so an entry can come due early; the core
//! then finds the connection not yet due and schedules it again. Entries
//! for a session that was forgotten or rescheduled earlier are stale and
//! are skipped when they surface.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::time::Instant;

use ofscp_core::wire::SessionId;

/// The timer queue.
#[derive(Debug, Default)]
pub struct Timers {
    heap: BinaryHeap<Reverse<(Instant, SessionId)>>,
    /// Each session's live entry.
    live: HashMap<SessionId, Instant>,
}

impl Timers {
    /// Wake `session` at `at`, unless it is already to be woken sooner.
    pub fn schedule(&mut self, session: &SessionId, at: Instant) {
        if self.live.get(session).is_some_and(|t| *t <= at) {
            return;
        }
        self.live.insert(session.clone(), at);
        self.heap.push(Reverse((at, session.clone())));
    }

    /// Stop waking `session`.
    pub fn forget(&mut self, session: &SessionId) {
        self.live.remove(session);
    }

    /// Take every session due by `now`.
    pub fn due(&mut self, now: Instant) -> Vec<SessionId> {
        let mut due = Vec::new();
        while let Some(Reverse((at, _))) = self.heap.peek()
            && *at <= now
        {
            if let Some(Reverse((at, session))) = self.heap.pop()
                && self.live.get(&session) == Some(&at)
            {
                self.live.remove(&session);
                due.push(session);
            }
        }
        due
    }

    /// The earliest live entry.
    pub fn next(&mut self) -> Option<Instant> {
        while let Some(Reverse((at, session))) = self.heap.peek() {
            if self.live.get(session) == Some(at) {
                return Some(*at);
            }
            self.heap.pop();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn only_due_live_entries_come_out() {
        let (a, b) = (
            SessionId::new("cps_a").unwrap(),
            SessionId::new("cps_b").unwrap(),
        );
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut t = Timers::default();
        t.schedule(&a, ms(10));
        t.schedule(&a, ms(30)); // later: the earlier entry stands
        t.schedule(&b, ms(20));
        t.schedule(&b, ms(5)); // sooner: replaces it
        assert_eq!(t.next(), Some(ms(5)));
        assert_eq!(t.due(ms(1)), Vec::<SessionId>::new());
        assert_eq!(t.due(ms(10)), vec![b.clone(), a.clone()]);
        // b's stale entry at 20 never comes out.
        assert_eq!(t.due(ms(100)), Vec::<SessionId>::new());
        assert_eq!(t.next(), None);
        t.schedule(&a, ms(50));
        t.forget(&a);
        assert_eq!(t.next(), None);
    }
}
