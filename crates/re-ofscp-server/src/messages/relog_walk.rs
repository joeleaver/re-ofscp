//! Step 2 of moving a direct conversation's log (`relog.rs`): handing the
//! placeholders of both sides their final positions in merged order.
//!
//! Only messages are walked: step 1 deleted both sides' timeline events,
//! so each message takes one position, standing as it now does (§7.4
//! *Cursors across a merge*, lost-conn/ofscp#79). Each side is read in
//! its own order (by the position it had), a batch of point lookups at a
//! time, and the two are merged by `createdAt`: the target's next message
//! unless the moved side's next one is strictly earlier. Positions are
//! handed out one write at a time, so those handed out are always
//! `1..=k`; a walk resumed after a crash finds `k` and goes on from the
//! placeholders left, which are exactly the rest of the merge (a merge's
//! next pick depends only on the two sides' heads).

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
struct PosRow {
    pos: String,
}

/// One message of a side, at its placeholder.
struct Item {
    /// Its position on its own side.
    seq: i64,
    /// Its `createdAt`, in microseconds.
    at: i64,
    message_id: String,
    /// Its placeholder position.
    pos: String,
}

/// Microseconds from a stored timestamp; an unreadable one sorts first.
///
/// Every row this reads was written with a time this provider formatted,
/// so an unreadable one means a damaged row. Sorting it first places it
/// as early as the merge allows, which is right after its predecessor on
/// its own side, since each side keeps its order: it stays beside the
/// messages it was written among, rather than drifting to the end of the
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

    /// The side's next message, reading batches until one is found or the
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
            let messages: Vec<HeldMessage> =
                lookup(db, "Message.filter(", ".pos == ", &keys).await?;
            let mut items: Vec<Item> = messages
                .into_iter()
                .filter_map(|m| {
                    seq_of(&m.pos).map(|seq| Item {
                        seq,
                        at: micros(&m.created_at),
                        message_id: m.message_id,
                        pos: m.pos,
                    })
                })
                .collect();
            items.sort_by_key(|i| i.seq);
            self.buf.extend(items);
            self.next = end + 1;
        }
        Ok(self.buf.front())
    }
}

impl Messages {
    /// Hand every placeholder of `new` its final position (module docs),
    /// guarded on `guarded` (`Messages::relog`): the target's side held
    /// positions `1..=a`, the moved side `1..=b`.
    /// Returns the last position handed out. With `limit`, it stops once
    /// positions `1..=limit` are handed out (for crash tests,
    /// `RelogStop`).
    pub(super) async fn walk(
        &self,
        (new, guarded): (&str, &[String]),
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
                // Ties go to the target (§7.4).
                (Some(t), Some(g)) if g < t => &mut moved,
                (Some(_), _) => &mut target,
                (None, Some(_)) => &mut moved,
            };
            let Some(item) = side.buf.pop_front() else {
                return Ok(k);
            };
            k += 1;
            place(db, (new, guarded), &item, k).await?;
        }
    }

    /// How many final positions of `new` are handed out: they are always
    /// `1..=k` (module docs), and only messages hold them.
    async fn handed_out(&self, new: &str) -> Result<i64, DbError> {
        let db = self.store.db();
        let mut from = 1;
        loop {
            let keys: Vec<String> = (from..from + BATCH).map(|s| position(new, s)).collect();
            let messages: Vec<PosRow> = lookup(db, "Message.filter(", ".pos == ", &keys).await?;
            let found: BTreeSet<i64> = messages
                .iter()
                .filter_map(|r| super::store::position_n(new, &r.pos))
                .collect();
            if let Some(gap) = (from..from + BATCH).find(|s| !found.contains(s)) {
                return Ok(gap - 1);
            }
            from += BATCH;
        }
    }
}

/// Write `item` at final position `k` of `new`, while it still holds its
/// placeholder: an update of the one row its `@unique` id selects,
/// guarded on `guarded` (`Ql::update_one`).
async fn place(
    db: &Db,
    (new, guarded): (&str, &[String]),
    item: &Item,
    k: i64,
) -> Result<(), DbError> {
    let filter = Ql::new(".message_id == ")
        .str(&item.message_id)
        .raw(" && .pos == ")
        .str(&item.pos);
    let set = Ql::new("pos: ")
        .str(&position(new, k))
        .raw(", seq: ")
        .int(k);
    let q = Ql::update_one("Message", filter, set).guarded_on_all(guarded);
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
