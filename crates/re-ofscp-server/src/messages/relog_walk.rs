//! Step 2 of moving a direct conversation's log (`relog.rs`): handing the
//! placeholders of both sides their final positions in merged order.
//!
//! Each side is read in its own order (by the position it had), a batch
//! of point lookups at a time, and the two are merged by stored time,
//! the target's side first on a tie. Positions are handed out one write
//! at a time, so those handed out are always `1..=k`; a walk resumed
//! after a crash finds `k` and goes on from the placeholders left, which
//! are exactly the rest of the merge (a merge's next pick depends only on
//! the two sides' heads).

use std::collections::{BTreeSet, VecDeque};

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::Messages;
use super::relog::{BATCH, MOVED, TARGET, placeholder};
use super::store::position;
use crate::db::lookup::lookup;
use crate::db::{Db, DbError, Ql};
use crate::timefmt;

#[derive(Deserialize)]
struct HeldMessage {
    message_id: String,
    pos: String,
    created_at: String,
}

#[derive(Deserialize)]
struct HeldEvent {
    pos: String,
    at: String,
}

#[derive(Deserialize)]
struct PosRow {
    pos: String,
}

/// What sits at a placeholder.
enum What {
    Message(String),
    Event,
}

/// One item of a side, at its placeholder.
struct Item {
    /// Its position on its own side.
    seq: i64,
    /// Its stored time, in microseconds.
    at: i64,
    what: What,
    /// Its placeholder position.
    pos: String,
}

/// Microseconds from a stored timestamp; an unreadable one sorts first.
///
/// Every row this reads was written with a time this provider formatted,
/// so an unreadable one means a damaged row. Sorting it first places it
/// as early as the merge allows, which is right after its predecessor on
/// its own side, since each side keeps its order: it stays beside the
/// items it was written among, rather than drifting to the end of the
/// merged log (as `i64::MAX` would make it) where it would be read as
/// the newest. The move never fails on it, so one damaged row cannot
/// keep a guest upgrade from finishing.
fn micros(t: &str) -> i64 {
    OffsetDateTime::parse(t, &Rfc3339)
        .map(timefmt::unix_micros)
        .unwrap_or(i64::MIN)
}

/// One side's placeholders, read in order.
struct Side<'a> {
    new: &'a str,
    tag: char,
    next: i64,
    last: i64,
    buf: VecDeque<Item>,
}

impl<'a> Side<'a> {
    fn new(new: &'a str, tag: char, last: i64) -> Self {
        Self {
            new,
            tag,
            next: 1,
            last,
            buf: VecDeque::new(),
        }
    }

    /// The side's next item, reading batches until one is found or the
    /// side ends.
    async fn head(&mut self, db: &Db) -> Result<Option<&Item>, DbError> {
        while self.buf.is_empty() && self.next <= self.last {
            let end = self.last.min(self.next + BATCH - 1);
            let keys: Vec<String> = (self.next..=end)
                .map(|s| placeholder(self.new, self.tag, s))
                .collect();
            let seq_of = |pos: &str| {
                pos.rsplit_once(&format!("~{}", self.tag))
                    .and_then(|(_, n)| n.parse::<i64>().ok())
            };
            let mut items = Vec::new();
            let messages: Vec<HeldMessage> =
                lookup(db, "Message.filter(", ".pos == ", &keys).await?;
            for m in messages {
                if let Some(seq) = seq_of(&m.pos) {
                    items.push(Item {
                        seq,
                        at: micros(&m.created_at),
                        what: What::Message(m.message_id),
                        pos: m.pos,
                    });
                }
            }
            let events: Vec<HeldEvent> =
                lookup(db, "TimelineEvent.filter(", ".pos == ", &keys).await?;
            for e in events {
                if let Some(seq) = seq_of(&e.pos) {
                    items.push(Item {
                        seq,
                        at: micros(&e.at),
                        what: What::Event,
                        pos: e.pos,
                    });
                }
            }
            items.sort_by_key(|i| i.seq);
            self.buf.extend(items);
            self.next = end + 1;
        }
        Ok(self.buf.front())
    }
}

impl Messages {
    /// Hand every placeholder of `new` its final position (module docs):
    /// the target's side held positions `1..=a`, the moved side `1..=b`.
    /// Returns the last position handed out. With `limit`, it stops once
    /// positions `1..=limit` are handed out (for crash tests,
    /// `RelogStop`).
    pub(super) async fn walk(
        &self,
        new: &str,
        a: i64,
        b: i64,
        limit: Option<i64>,
    ) -> Result<i64, DbError> {
        let db = self.store.db();
        let mut k = self.handed_out(new).await?;
        let mut target = Side::new(new, TARGET, a);
        let mut moved = Side::new(new, MOVED, b);
        loop {
            if limit.is_some_and(|l| k >= l) {
                return Ok(k);
            }
            let t = target.head(db).await?.map(|i| i.at);
            let g = moved.head(db).await?.map(|i| i.at);
            let side = match (t, g) {
                (None, None) => return Ok(k),
                (Some(t), Some(g)) if g < t => &mut moved,
                (Some(_), _) => &mut target,
                (None, Some(_)) => &mut moved,
            };
            let Some(item) = side.buf.pop_front() else {
                return Ok(k);
            };
            k += 1;
            place(db, new, &item, k).await?;
        }
    }

    /// How many final positions of `new` are handed out: they are always
    /// `1..=k` (module docs).
    async fn handed_out(&self, new: &str) -> Result<i64, DbError> {
        let db = self.store.db();
        let mut from = 1;
        loop {
            let keys: Vec<String> = (from..from + BATCH).map(|s| position(new, s)).collect();
            let mut found = BTreeSet::new();
            let messages: Vec<PosRow> = lookup(db, "Message.filter(", ".pos == ", &keys).await?;
            let events: Vec<PosRow> =
                lookup(db, "TimelineEvent.filter(", ".pos == ", &keys).await?;
            for r in messages.into_iter().chain(events) {
                if let Some(n) = super::store::position_n(new, &r.pos) {
                    found.insert(n);
                }
            }
            if let Some(gap) = (from..from + BATCH).find(|s| !found.contains(s)) {
                return Ok(gap - 1);
            }
            from += BATCH;
        }
    }
}

/// Write `item` at final position `k` of `new`.
async fn place(db: &Db, new: &str, item: &Item, k: i64) -> Result<(), DbError> {
    let head = match &item.what {
        What::Message(id) => Ql::new("Message.filter(.message_id == ")
            .str(id)
            .raw(" && .pos == ")
            .str(&item.pos),
        What::Event => Ql::new("TimelineEvent.filter(.pos == ").str(&item.pos),
    };
    let q = head
        .raw(").update({ pos: ")
        .str(&position(new, k))
        .raw(", seq: ")
        .int(k)
        .raw(" })");
    db.write_one_object(&q).await.map(drop)
}

#[cfg(test)]
mod tests {
    use super::micros;

    #[test]
    fn stored_times_compare_to_the_microsecond() {
        assert!(micros("2026-01-01T00:00:00.000001Z") > micros("2026-01-01T00:00:00Z"));
        assert_eq!(micros("not a time"), i64::MIN);
    }
}
