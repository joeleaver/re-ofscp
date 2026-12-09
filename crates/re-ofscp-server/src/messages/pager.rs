//! Paging over a sparse sequence of positions (§7.2 paging parameters).
//!
//! History, replies and reactions all live at integer positions 1, 2, 3…
//! (a channel's timeline, a message's replies, a message's reactions; see
//! `schema.rhype`). Some positions hold nothing: an edit's or delete's
//! timeline position holds no message, a write that failed after taking
//! its position left a gap, and a removed reaction left one too. A page is
//! read by asking for batches of exact positions, nearest the cursor
//! first, until it is full, the sequence ends, or [`MAX_SCAN`] positions
//! have been looked at.
//!
//! Cursors are opaque strings (§7.2): a one-letter tag naming the endpoint
//! kind, then the position. A cursor with another endpoint's tag is
//! refused, as cursors are "only valid on the endpoint that issued them".
//! A timeline cursor also carries the generation of the log that issued
//! it ([`Mark`]): a log rebuilt by a guest upgrade hands its positions out
//! afresh, and a cursor of an earlier generation (or of another
//! conversation's log) no longer marks the same point (§7.4 *Cursors
//! across a merge*, lost-conn/ofscp#78; docs/decisions/0036). Generation
//! 0, a log never rebuilt, is left unstamped (`t{n}`), so cursors issued
//! before generations existed still resume; a later one is `t{n}g{gen}`.

use std::collections::HashMap;
use std::future::Future;

use ofscp_core::wire::Page;

use super::error::MessageError;
use super::validate::Invalid;
use crate::query::{self, QueryParams};

/// `limit` when absent or unusable (§7.2).
pub const DEFAULT_LIMIT: usize = 50;
/// The largest `limit`; larger values are clamped (§7.2).
pub const MAX_LIMIT: usize = 100;
/// Most positions one page looks at. A page cut short by it still carries
/// `nextCursor`, so the client walks on past a long run of gaps.
pub const MAX_SCAN: i64 = 2000;
/// Most positions asked for in one query.
const BATCH: i64 = 100;

/// Which endpoint a cursor belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorKind {
    /// A log's timeline (`…/messages`, and live events' `cursor`), in the
    /// given generation of the log ([`Mark`]).
    Timeline(i64),
    /// A message's replies by their position among the parent's (`r{n}`):
    /// the reply listing issued these before it paged in the timeline's
    /// cursors, and still takes them (`scoped_replies.rs`).
    Replies,
    /// A message's reactions (`…/reactions`).
    Reactions,
}

impl CursorKind {
    fn tag(self) -> char {
        match self {
            CursorKind::Timeline(_) => 't',
            CursorKind::Replies => 'r',
            CursorKind::Reactions => 'x',
        }
    }
}

/// The cursor for position `pos` of `kind`.
pub fn encode_cursor(kind: CursorKind, pos: i64) -> String {
    match kind {
        CursorKind::Timeline(generation) => Mark {
            seq: pos,
            generation,
        }
        .cursor(),
        _ => format!("{}{pos}", kind.tag()),
    }
}

/// The position a cursor of `kind` names, or `None` if it is not one: a
/// timeline cursor of another generation of the log is not.
pub fn decode_cursor(kind: CursorKind, cursor: &str) -> Option<i64> {
    match kind {
        CursorKind::Timeline(generation) => Mark::parse(cursor)
            .filter(|m| m.generation == generation)
            .map(|m| m.seq),
        _ => number(cursor.strip_prefix(kind.tag())?),
    }
}

/// A non-negative decimal number of at most 18 digits.
fn number(digits: &str) -> Option<i64> {
    if digits.is_empty() || digits.len() > 18 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// A timeline position, and the generation of the log that handed it
/// out (module docs): what a timeline cursor names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    /// The position.
    pub seq: i64,
    /// The log's generation: 0 until a guest upgrade first rebuilds it.
    pub generation: i64,
}

impl Mark {
    /// Its cursor: `t{seq}`, then `g{generation}` unless that is 0.
    pub fn cursor(self) -> String {
        match self.generation {
            0 => format!("t{}", self.seq),
            g => format!("t{}g{g}", self.seq),
        }
    }

    /// The mark a timeline cursor names, of whatever generation, or `None`
    /// if it is not a timeline cursor. A stamped generation is never 0, so
    /// each mark has one cursor.
    pub fn parse(cursor: &str) -> Option<Mark> {
        let rest = cursor.strip_prefix('t')?;
        let (seq, generation) = match rest.split_once('g') {
            None => (number(rest)?, 0),
            Some((seq, g)) => (number(seq)?, number(g).filter(|g| *g > 0)?),
        };
        Some(Mark { seq, generation })
    }
}

/// The direction of travel (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Newest first (the default).
    Backward,
    /// Oldest first.
    Forward,
}

/// A request for one page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    /// The direction of travel.
    pub direction: Direction,
    /// The exclusive starting position, if the client sent a cursor.
    pub cursor: Option<i64>,
    /// How many items at most.
    pub limit: usize,
}

/// A cursor that is not one of this endpoint's (`400`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("cursor is not one this endpoint issued")]
pub struct BadCursor;

impl PageRequest {
    /// The paging parameters of a request (§7.2): `400` if one is given
    /// more than once (§2.5), or for a cursor this endpoint could not have
    /// issued; otherwise as [`Self::from_params`] reads them.
    pub fn from_query(kind: CursorKind, query: &QueryParams) -> Result<Self, MessageError> {
        let params = query
            .defined(query::PAGING)
            .map_err(|e| Invalid(e.to_string()))?;
        Ok(Self::from_params(kind, &params)?)
    }

    /// The paging parameters, each given once (§7.2): an unknown
    /// `direction` is `backward`, and an absent, non-numeric or
    /// non-positive `limit` is the default; neither is an error. Only a
    /// cursor this endpoint could not have issued is refused.
    pub fn from_params(kind: CursorKind, q: &HashMap<String, String>) -> Result<Self, BadCursor> {
        let direction = match q.get("direction").map(String::as_str) {
            Some("forward") => Direction::Forward,
            _ => Direction::Backward,
        };
        let cursor = match q.get("cursor") {
            None => None,
            Some(c) => Some(decode_cursor(kind, c).ok_or(BadCursor)?),
        };
        Ok(Self {
            direction,
            cursor,
            limit: parse_limit(q.get("limit").map(String::as_str)),
        })
    }
}

/// §7.2 `limit`: fractional values round down, larger ones clamp to
/// [`MAX_LIMIT`], anything else unusable means [`DEFAULT_LIMIT`].
fn parse_limit(raw: Option<&str>) -> usize {
    parse_limit_within(raw, DEFAULT_LIMIT, MAX_LIMIT)
}

/// A `limit` read as §7.2 reads it, for an endpoint with its own default
/// and maximum (the notification feed's are 30 and 100, §10.1).
pub fn parse_limit_within(raw: Option<&str>, default: usize, max: usize) -> usize {
    let Some(v) = raw.and_then(|s| s.trim().parse::<f64>().ok()) else {
        return default;
    };
    if !v.is_finite() || v < 1.0 {
        return default;
    }
    // Clamp before converting, so a huge value cannot overflow.
    v.min(max as f64).floor() as usize
}

/// One page: the items in the direction of travel, each with its
/// position, and the page's cursors.
#[derive(Debug, Clone, PartialEq)]
pub struct Walked<T> {
    /// The items, with their positions.
    pub items: Vec<(i64, T)>,
    /// `nextCursor` and `prevCursor`.
    pub page: Page,
}

/// Read one page of a sequence whose last position is `last`. `fetch`
/// returns the items found at the positions it is given (any order, gaps
/// left out).
pub async fn walk<T, E, F, Fut>(
    kind: CursorKind,
    req: PageRequest,
    last: i64,
    mut fetch: F,
) -> Result<Walked<T>, E>
where
    F: FnMut(Vec<i64>) -> Fut,
    Fut: Future<Output = Result<Vec<(i64, T)>, E>>,
{
    let (step, mut next) = match req.direction {
        Direction::Backward => (-1, req.cursor.map_or(last, |c| c.min(last + 1) - 1)),
        Direction::Forward => (1, req.cursor.map_or(1, |c| c.max(0) + 1)),
    };
    let in_range = |p: i64| (1..=last).contains(&p);
    let mut items: Vec<(i64, T)> = Vec::new();
    let mut scanned = 0;
    let mut last_scanned = None;
    while items.len() <= req.limit && in_range(next) && scanned < MAX_SCAN {
        let want = (req.limit + 1 - items.len()) as i64;
        let size = want.clamp(1, BATCH).min(MAX_SCAN - scanned);
        let positions: Vec<i64> = (0..size)
            .map(|i| next + i * step)
            .take_while(|p| in_range(*p))
            .collect();
        let Some(&end) = positions.last() else {
            break;
        };
        scanned += positions.len() as i64;
        last_scanned = Some(end);
        next = end + step;
        let mut found = fetch(positions).await?;
        found.sort_by_key(|(p, _)| p * step);
        items.extend(found);
    }
    let more_left = in_range(next) && last_scanned.is_some();
    let next_cursor = if items.len() > req.limit {
        items.truncate(req.limit);
        items.last().map(|(p, _)| *p)
    } else if more_left {
        // Cut short by the scan budget: there may be more past the gaps.
        last_scanned
    } else {
        None
    };
    Ok(Walked {
        page: Page {
            next_cursor: next_cursor.map(|p| encode_cursor(kind, p)),
            prev_cursor: items.first().map(|(p, _)| encode_cursor(kind, *p)),
        },
        items,
    })
}

/// One page of `items`, a whole sequence already read (each with its
/// position, in any order), with the same cursors and order as [`walk`]
/// would give over their positions.
pub fn page_of<T>(kind: CursorKind, req: PageRequest, mut items: Vec<(i64, T)>) -> Walked<T> {
    match req.direction {
        Direction::Backward => {
            items.retain(|(p, _)| req.cursor.is_none_or(|c| *p < c));
            items.sort_by_key(|(p, _)| std::cmp::Reverse(*p));
        }
        Direction::Forward => {
            items.retain(|(p, _)| req.cursor.is_none_or(|c| *p > c));
            items.sort_by_key(|(p, _)| *p);
        }
    }
    let next_cursor = if items.len() > req.limit {
        items.truncate(req.limit);
        items.last().map(|(p, _)| *p)
    } else {
        None
    };
    Walked {
        page: Page {
            next_cursor: next_cursor.map(|p| encode_cursor(kind, p)),
            prev_cursor: items.first().map(|(p, _)| encode_cursor(kind, *p)),
        },
        items,
    }
}

#[cfg(test)]
#[path = "pager_tests.rs"]
mod tests;
