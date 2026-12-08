//! A channel's `callLimit` as of one revision of the channel (§9.6), and
//! the limits written while a join or move was reading one.
//!
//! A join (or a move) reads the channel, awaits, and only then takes the
//! call lock. A `PATCH` that changes `callLimit` in that window writes the
//! channel and tells the live call, which may not exist yet. Without
//! ordering, the join would then start the call with, or write back, the
//! limit it read before the change, and the call would report it until the
//! next join. Two rules close that window:
//!
//! * **The newest revision wins.** Every limit carries the channel revision
//!   it was read at or written in ([`CallLimitAt`]). The live call keeps the
//!   newest it has seen, so neither a join that read an older revision nor
//!   a `PATCH` whose report arrives late can put an older limit back.
//! * **Changes are kept for the readers in flight.** Before it reads the
//!   channel, a join or move registers ([`PendingLimits::register`]). A
//!   `PATCH` reports its limit under the call lock, and while anyone is
//!   registered for that channel the report is kept as well
//!   ([`PendingLimits::record`]), so a join that starts the channel's call
//!   after the change uses the newer limit even though no call held it. The
//!   entry goes when its last reader finishes, so this holds only as many
//!   entries as there are joins and moves in flight.
//!
//! A `PATCH` reports only after its write commits, so a reader that
//! registered after the report reads the new revision from the database.

use std::collections::HashMap;
use std::num::NonZeroU32;

use ofscp_core::LocalId;

/// A channel's `callLimit` as of one channel revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CallLimitAt {
    /// The limit; `None` is no limit beyond the topology's cap.
    pub limit: Option<NonZeroU32>,
    /// The channel revision it was read at or written in.
    pub revision: i64,
}

impl CallLimitAt {
    /// `limit` as of channel revision `revision`.
    pub fn new(limit: Option<NonZeroU32>, revision: i64) -> Self {
        Self { limit, revision }
    }

    /// Whichever of the two is of the newer revision; `other` on a tie,
    /// when both describe the same write.
    #[must_use]
    pub fn newest(self, other: Self) -> Self {
        if self.revision > other.revision {
            self
        } else {
            other
        }
    }
}

/// A channel, as `(group, channel)`.
pub(super) type ChannelKey = (LocalId, LocalId);

/// The readers in flight for one channel and the newest limit reported
/// since the first of them registered.
#[derive(Debug, Default)]
struct Slot {
    readers: usize,
    newest: Option<CallLimitAt>,
}

/// The `callLimit` reports kept for joins and moves in flight.
#[derive(Debug, Default)]
pub(super) struct PendingLimits {
    slots: HashMap<ChannelKey, Slot>,
}

impl PendingLimits {
    /// A reader of `key` is about to read the channel.
    pub fn register(&mut self, key: &ChannelKey) {
        self.slots.entry(key.clone()).or_default().readers += 1;
    }

    /// A reader of `key` has finished; the channel's entry goes with its
    /// last reader.
    pub fn release(&mut self, key: &ChannelKey) {
        if let Some(slot) = self.slots.get_mut(key) {
            slot.readers = slot.readers.saturating_sub(1);
            if slot.readers == 0 {
                self.slots.remove(key);
            }
        }
    }

    /// `key`'s limit was written as `at`: keep it while anyone reads `key`.
    pub fn record(&mut self, key: &ChannelKey, at: CallLimitAt) {
        if let Some(slot) = self.slots.get_mut(key) {
            slot.newest = Some(slot.newest.map_or(at, |n| n.newest(at)));
        }
    }

    /// What a reader of `key` should use, having read `read`: the newer of
    /// it and any limit reported since it registered.
    pub fn resolve(&self, key: &ChannelKey, read: CallLimitAt) -> CallLimitAt {
        match self.slots.get(key).and_then(|s| s.newest) {
            Some(newest) => read.newest(newest),
            None => read,
        }
    }

    /// How many channels have readers in flight.
    #[cfg(test)]
    pub fn channels(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(c: &str) -> ChannelKey {
        (LocalId::new("g").unwrap(), LocalId::new(c).unwrap())
    }

    fn at(limit: u32, revision: i64) -> CallLimitAt {
        CallLimitAt::new(NonZeroU32::new(limit), revision)
    }

    #[test]
    fn the_newer_revision_wins_either_way_round() {
        assert_eq!(at(2, 1).newest(at(5, 2)), at(5, 2));
        assert_eq!(at(5, 2).newest(at(2, 1)), at(5, 2));
        assert_eq!(at(0, 3).newest(at(4, 3)), at(4, 3));
    }

    #[test]
    fn a_change_reported_while_reading_supersedes_the_older_read() {
        let mut p = PendingLimits::default();
        p.register(&key("a"));
        p.record(&key("a"), at(5, 2));
        p.record(&key("a"), at(9, 1)); // a late report of an older write
        assert_eq!(p.resolve(&key("a"), at(2, 1)), at(5, 2));
        // A read of a newer revision than any report stands.
        assert_eq!(p.resolve(&key("a"), at(7, 3)), at(7, 3));
        // Another channel is untouched.
        assert_eq!(p.resolve(&key("b"), at(2, 1)), at(2, 1));
    }

    #[test]
    fn reports_are_kept_only_while_someone_reads() {
        let mut p = PendingLimits::default();
        p.record(&key("a"), at(5, 2));
        assert_eq!(p.channels(), 0, "nobody was reading");
        p.register(&key("a"));
        p.register(&key("a"));
        p.record(&key("a"), at(5, 2));
        p.release(&key("a"));
        assert_eq!(p.resolve(&key("a"), at(2, 1)), at(5, 2), "one reader left");
        p.release(&key("a"));
        assert_eq!(p.channels(), 0);
        p.release(&key("a"));
        assert_eq!(p.channels(), 0, "an extra release is harmless");
    }
}
