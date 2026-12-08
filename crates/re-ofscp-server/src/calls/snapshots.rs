//! Which channel-call events a connection's own snapshot already covers
//! (0028, *Audience*).
//!
//! A connection that joins a channel's call, or is moved into one, gets the
//! call's snapshot in its `call.joined` or `call.moved`. Every event about
//! that channel that happened before is in that snapshot. The fan-out
//! worker may still be holding such an event, queued before the join. It
//! must not deliver it to that connection, even after the connection has
//! left the call again. The late event would rewind the state the snapshot
//! gave it, and nothing later corrects that: the connection got the events
//! in between as a participant, and they are skipped for it.
//!
//! So each channel event gets a step number as it is queued, and each
//! snapshot records the step it covers, by connection and channel. Both
//! happen under the call lock, so their order is the order of the steps.
//! The worker skips a connection whose snapshot of the job's channel is
//! newer than the job.

use std::collections::HashMap;

use ofscp_core::LocalId;

use crate::ws::ConnId;

/// The step numbers of channel events and the snapshots that cover them.
/// Used only with the call book's lock held.
#[derive(Debug, Default)]
pub struct Snapshots {
    /// The number the next channel event gets.
    next: u64,
    /// For each connection and channel, the first step its latest snapshot
    /// does not cover.
    covered: HashMap<(ConnId, LocalId), u64>,
}

impl Snapshots {
    /// Number a channel event as it is queued.
    pub fn step(&mut self) -> u64 {
        let step = self.next;
        self.next += 1;
        step
    }

    /// `conn` was just sent a snapshot of `channel`'s call: it covers every
    /// step numbered so far.
    pub fn sent(&mut self, conn: ConnId, channel: &LocalId) {
        self.covered.insert((conn, channel.clone()), self.next);
    }

    /// The connections whose snapshot of `channel` covers `step`.
    pub fn covering<'a>(
        &'a self,
        channel: &'a LocalId,
        step: u64,
    ) -> impl Iterator<Item = ConnId> + 'a {
        self.covered
            .iter()
            .filter(move |((_, c), first_uncovered)| c == channel && **first_uncovered > step)
            .map(|((conn, _), _)| *conn)
    }

    /// The worker has dealt with `step`, and so with every earlier one
    /// (it takes them in order): forget the snapshots that cover no later
    /// step.
    pub fn delivered(&mut self, step: u64) {
        self.covered
            .retain(|_, first_uncovered| *first_uncovered > step + 1);
    }

    /// `conn` closed.
    pub fn forget(&mut self, conn: ConnId) {
        self.covered.retain(|(c, _), _| *c != conn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(n: u64) -> ConnId {
        ConnId(n)
    }

    #[test]
    fn a_snapshot_covers_the_steps_before_it_and_no_later_ones() {
        let ch = LocalId::new("chn_1").unwrap();
        let other = LocalId::new("chn_2").unwrap();
        let mut s = Snapshots::default();
        let early = s.step();
        s.sent(conn(1), &ch);
        let late = s.step();
        assert_eq!(s.covering(&ch, early).collect::<Vec<_>>(), [conn(1)]);
        assert_eq!(s.covering(&ch, late).count(), 0);
        assert_eq!(s.covering(&other, early).count(), 0, "per channel");
    }

    #[test]
    fn delivered_and_forget_drop_what_can_no_longer_matter() {
        let ch = LocalId::new("chn_1").unwrap();
        let mut s = Snapshots::default();
        let first = s.step();
        let second = s.step();
        s.sent(conn(1), &ch);
        s.sent(conn(2), &ch);
        s.delivered(first);
        assert_eq!(s.covering(&ch, second).count(), 2, "second still pending");
        s.forget(conn(2));
        assert_eq!(s.covering(&ch, second).collect::<Vec<_>>(), [conn(1)]);
        s.delivered(second);
        assert!(s.covered.is_empty());
    }
}
