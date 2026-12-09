//! A message's reply listing (§7.2 *Replies*; §7.4 for a DM's), paged in
//! the log's timeline cursor space.
//!
//! §7.2 makes a channel's timeline cursors one space: a reply listing's
//! `nextCursor` and `prevCursor` are valid as the channel's history
//! cursor and `subscribe.since`, and a timeline event's `cursor` is valid
//! here; a DM conversation's cursors are interchangeable the same way on
//! this provider. So the listing issues timeline cursors (`t{seq}`, with
//! the log's generation `g{gen}` once a guest upgrade rebuilt it,
//! `pager::Mark`) and takes any timeline cursor of the log's current
//! generation; one of another generation is `400`, as in history. The
//! `r{n}` cursors it issued before are still taken: `n` is a reply's
//! position among its parent's replies, which never changes (a guest
//! merge keys replies by the parent's id), so such a cursor still marks
//! the same point.
//!
//! Replies are stored at their position among the parent's replies
//! (`reply_pos`, `1..=reply_seq`), and those positions follow timeline
//! order: a log's creates take turns through its one pending slot, each
//! taking its timeline position and then its reply position, and a guest
//! merge keeps each side's own order (`relog.rs`). So a timeline cursor
//! becomes a reply position by a binary search over point lookups, and
//! the page is read by reply position. A reply position holds no row only
//! in damaged data (a reply never written gives its position back, and a
//! deleted reply stays as a tombstone); such a gap is read past, never
//! stopped at.

use ofscp_core::LocalId;
use ofscp_core::wire::{MessagesPage, Page, TimelineItem};

use super::error::MessageError;
use super::log;
use super::model::StoredMessage;
use super::pager::{CursorKind, Direction, Mark, PageRequest};
use super::scoped::ScopedLog;
use super::store::MessageStore;
use crate::db::DbError;
use crate::query::QueryParams;

/// Reply positions read per lookup.
const BATCH: i64 = 100;

/// What a request's cursor names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// A timeline position.
    Timeline(i64),
    /// A reply position (an `r{n}` cursor).
    Reply(i64),
}

impl ScopedLog<'_> {
    /// One page of message `message_id`'s replies, in timeline order
    /// (module docs): `404` if the log holds no such message.
    pub async fn replies(
        &self,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, MessageError> {
        let parent = self.message(message_id).await?;
        let store = &self.messages.store;
        let generation = log::read(store.db(), self.scope.log_key())
            .await?
            .generation();
        // The parameters are checked after any `404` (§2.5).
        let (req, at) = match PageRequest::from_query(CursorKind::Timeline(generation), query) {
            Ok(req) => (req, req.cursor.map(At::Timeline)),
            Err(e) => match PageRequest::from_query(CursorKind::Replies, query) {
                Ok(req) => (req, req.cursor.map(At::Reply)),
                Err(_) => return Err(e),
            },
        };
        let replies = Replies {
            store,
            parent: &parent.id,
            last: parent.reply_seq,
        };
        let start = match at {
            None => None,
            Some(At::Reply(n)) => Some(n),
            Some(At::Timeline(seq)) => Some(match req.direction {
                Direction::Forward => replies.at_or_before(seq).await?,
                Direction::Backward => replies.at_or_before(seq - 1).await? + 1,
            }),
        };
        let (items, more) = replies.page(req.direction, start, req.limit).await?;
        let cursor = |m: &StoredMessage| {
            Mark {
                seq: m.seq,
                generation,
            }
            .cursor()
        };
        Ok(MessagesPage {
            page: Page {
                next_cursor: if more { items.last().map(cursor) } else { None },
                prev_cursor: items.first().map(cursor),
            },
            items: items
                .iter()
                .map(|m| TimelineItem::Message(Box::new(m.to_wire())))
                .collect(),
        })
    }
}

/// One parent's replies, at reply positions `1..=last`.
struct Replies<'a> {
    store: &'a MessageStore,
    parent: &'a LocalId,
    last: i64,
}

impl Replies<'_> {
    /// The last reply position whose reply's timeline position is at most
    /// `seq` (0 for none): a reply cursor that marks the same point as the
    /// timeline cursor `seq` going forward (module docs).
    async fn at_or_before(&self, seq: i64) -> Result<i64, DbError> {
        // Every reply at or before `lo` is at or before `seq`; every one
        // from `hi` on is after it.
        let (mut lo, mut hi) = (0, self.last + 1);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            match self.first_from(mid, hi).await? {
                Some((n, at)) if at <= seq => lo = n,
                // `mid..n` holds no reply, so none from `mid` on is at or
                // before `seq`.
                _ => hi = mid,
            }
        }
        Ok(lo)
    }

    /// The first reply at a position in `from..to`: its reply position and
    /// its timeline position.
    async fn first_from(&self, from: i64, to: i64) -> Result<Option<(i64, i64)>, DbError> {
        let (mut at, mut size) = (from, 1);
        while at < to {
            let end = to.min(at + size);
            let ns: Vec<i64> = (at..end).collect();
            let found = self.store.replies_at(self.parent, &ns).await?;
            if let Some((n, m)) = found.into_iter().min_by_key(|(n, _)| *n) {
                return Ok(Some((n, m.seq)));
            }
            // A gap: read past it a batch at a time.
            (at, size) = (end, BATCH);
        }
        Ok(None)
    }

    /// Up to `limit` replies past the reply position `start` (exclusive;
    /// from the end `direction` starts at when `None`), in the direction
    /// of travel, and whether more follow.
    async fn page(
        &self,
        direction: Direction,
        start: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<StoredMessage>, bool), DbError> {
        let last = self.last;
        let (step, mut next) = match direction {
            Direction::Backward => (-1, start.map_or(last, |c| c.min(last + 1) - 1)),
            Direction::Forward => (1, start.map_or(1, |c| c.max(0) + 1)),
        };
        let in_range = |n: i64| (1..=last).contains(&n);
        let mut items: Vec<StoredMessage> = Vec::new();
        while items.len() <= limit && in_range(next) {
            let want = i64::try_from(limit + 1 - items.len()).unwrap_or(BATCH);
            let ns: Vec<i64> = (0..want.clamp(1, BATCH))
                .map(|i| next + i * step)
                .take_while(|n| in_range(*n))
                .collect();
            let Some(&end) = ns.last() else {
                break;
            };
            next = end + step;
            let mut found = self.store.replies_at(self.parent, &ns).await?;
            found.sort_by_key(|(n, _)| n * step);
            items.extend(found.into_iter().map(|(_, m)| m));
        }
        let more = items.len() > limit;
        items.truncate(limit);
        Ok((items, more))
    }
}
