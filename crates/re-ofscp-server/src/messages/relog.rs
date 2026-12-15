//! Moving a direct conversation's log to another `dmId` (§4.8.1, §7.4;
//! docs/decisions/0036, *Guests*): a guest upgrade re-derives the `dmId`
//! of every conversation the guest took part in, and the log moves with
//! it. Every row keyed by the log (`Message`, `Reaction`, `MessageTally`,
//! `UploadUse`, `ChannelLog`; its `TimelineEvent`s are dropped, below)
//! and every key built from its `dmId` (`pos`, `client_key`, `apos`,
//! `foreign_parent`, the tally keys) moves.
//!
//! **A merge of two logs.** Where the new `dmId` already has a log (the
//! target already talked with the same counterparty), the two are merged
//! as §7.4 *Cursors across a merge* orders it (lost-conn/ofscp#79): the
//! messages of both, each log keeping its own order, the target's next
//! message taken unless the moved log's next one has a strictly earlier
//! `createdAt`, and handed positions `1, 2, 3…` afresh, so the merged
//! timeline has no gaps. Each message holds one position, standing as it
//! now does (its row holds its current content, or its tombstone); the
//! edits and deletes on either timeline take none and are dropped. The
//! spec asks this of the moved messages; the target's are treated alike,
//! since every cursor into the target's timeline is cut off by the new
//! generation anyway (step 3), and one rule for both sides keeps the walk
//! a plain merge of messages. A log moved where the new `dmId` has none
//! is the same merge with an empty side: it keeps its order, its gaps
//! closed up. Message ids never change, so replies
//! (`reply_pos`, keyed by the parent's id) and reactions (`rpos`) stand.
//! Every message is then numbered afresh (`numbering.rs`): creation
//! ordinals, author ordinals and tallies. A moved message whose
//! `clientMessageId` its author already used in the merged log has it
//! cleared (§4.8.1: re-keyed messages are never dropped).
//!
//! **Fencing, and crashes.** Both logs leave `open` first, so no write
//! anywhere takes a position in them until the merge ends (a write that
//! took one just before takes its write back, `scoped.rs`), and a reader
//! meets a log that is not there for a moment. Each step is idempotent,
//! and the log rows' states say which step comes next, so a crash
//! anywhere is finished by running the move again:
//!
//! 1. the old log and the new one go `moving` (a missing new log is made
//!    so); each message of the new log moves to a placeholder position
//!    `"{new}:~t{seq}"`, and each of the old one to `"{new}:~g{seq}"`,
//!    re-keyed to the new `dmId`, and each side's timeline events are
//!    deleted. Placeholders keep each side's order, and the log rows keep
//!    each side's last position;
//! 2. the new log goes `merging`, and the placeholders are handed their
//!    final positions in merged order, one at a time, so those handed out
//!    are always `1..=k` and a resumed walk goes on from `k + 1`
//!    (`relog_walk.rs`);
//! 3. the reactions and upload uses follow, the old tallies go, the old
//!    log goes `settling` and the new one `open`, to be numbered, in a
//!    new generation (`log_moves.rs`): its positions were handed out
//!    afresh, so no cursor issued before marks the same point in it
//!    (§7.4 *Cursors across a merge*, lost-conn/ofscp#78);
//! 4. the caller re-keys what else names the old `dmId` (read markers,
//!    conversation entries) and then [`Messages::relogged`] marks the old
//!    log `rekeyed`. It stays, so no write can ever open a log under the
//!    old `dmId` again; a row that lands there anyway (a writer that took
//!    a position before step 1 and died before taking its write back, or
//!    a reaction, which takes no position) is found by the next move and
//!    merged the same way, which rebuilds the new log again and so gives
//!    it a generation again.
//!
//! A step whose compare-and-set finds the log moved on by someone else
//! (another process running the same move) fails with
//! [`DbError::Contended`] rather than carrying on from a state it did not
//! read; running the move again resumes from wherever that left it. The
//! one exception is a step whose end state is `rekeyed`
//! ([`Messages::relogged`], [`Messages::drop_log`]): if the re-read finds
//! the log already there, the other process did this step, and it
//! succeeds.
//!
//! A conversation that becomes one with oneself (the guest's with its
//! own target) is dropped instead ([`Messages::drop_log`]): its old log
//! goes `rekeyed` and its rows are purged as a deleted channel's are.

use futures_util::stream::{self, StreamExt, TryStreamExt};
use serde::Deserialize;

use super::Messages;
use super::log::{self, state};
use super::store::position;
use crate::db::lookup::lookup;
use crate::db::{DbError, Ql};

/// Positions read per batch.
pub(super) const BATCH: i64 = 100;
/// Rows rewritten at once in step 1.
const WRITES: usize = 16;
/// Attempts at fencing an open log that keeps changing.
const FENCE_ATTEMPTS: usize = 32;

/// The placeholder tag of the new log's own items.
pub(super) const TARGET: char = 't';
/// The placeholder tag of the moved log's items.
pub(super) const MOVED: char = 'g';

/// `Ok` if a step's compare-and-set applied; otherwise the log `channel_id`
/// was no longer `from`: someone else moved it on (module docs).
fn moved_on(applied: bool, channel_id: &str, from: &str) -> Result<(), DbError> {
    if applied {
        return Ok(());
    }
    Err(DbError::Contended(format!(
        "dm log {channel_id}: no longer {from:?} while a guest upgrade moved it"
    )))
}

/// The placeholder position of an item of side `tag` at `seq`.
pub(super) fn placeholder(new: &str, tag: char, seq: i64) -> String {
    format!("{new}:~{tag}{seq}")
}

/// The `apos` a message holds until it is numbered: no lookup by ordinal
/// asks for it, and it is unique.
fn held_apos(new: &str, author: &str, message_id: &str) -> String {
    format!("{new} {author} ~{message_id}")
}

#[derive(Deserialize)]
struct MovingMessage {
    message_id: String,
    seq: i64,
    author: String,
    client_key: String,
    #[serde(default)]
    foreign_parent: Option<String>,
}

/// The tables of a log's rows that hold no position: the table, its
/// filter on the log's key, and the update that moves a row to another.
const LOOSE: [(&str, &str, &str); 2] = [
    ("Reaction", ".channel_id == ", "channel_id: "),
    ("UploadUse", ".scope == ", "scope: "),
];

#[derive(Deserialize)]
struct KeyRow {
    key: String,
}

#[derive(Deserialize)]
struct MovingEvent {
    seq: i64,
}

#[derive(Deserialize)]
struct AnyRow {
    #[allow(dead_code)]
    channel_id: String,
}

/// Where [`Messages::relog_until`] stops a move, as a crash there would
/// leave it, for crash tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelogStop {
    /// Both logs `moving`, nothing held yet.
    Fenced,
    /// The new log's own items held, the moved log's not yet.
    TargetHeld,
    /// Both sides held, the new log `merging`, no final position handed
    /// out.
    Merging,
    /// The new log `merging`, with final positions `1..=n` handed out.
    Placed(i64),
    /// The old log `settling`, the new one open in its new generation and
    /// not yet numbered; nothing of step 4 done.
    Settling,
}

/// What [`Messages::relog`] left to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relogged {
    /// Nothing was left under the old `dmId`.
    Nothing,
    /// The old log's rows are in the new one: re-key what else names the
    /// old `dmId`, then call [`Messages::relogged`].
    Settling,
}

impl Messages {
    /// Move the log of `old` into `new`'s (module docs). `guarded` are the
    /// conversation's other participants (all but the guest being
    /// upgraded): every write that puts a row into either log is guarded
    /// on them (`Ql::guarded_on`; docs/decisions/0040, *Which writes are
    /// guarded*).
    pub async fn relog(
        &self,
        old: &str,
        new: &str,
        guarded: &[String],
    ) -> Result<Relogged, DbError> {
        let (lo, hi) = if old < new { (old, new) } else { (new, old) };
        let _w1 = self.locks.lock(lo).await;
        let _w2 = self.locks.lock(hi).await;
        let settling = {
            let _n1 = self.numbering.lock(lo).await;
            let _n2 = self.numbering.lock(hi).await;
            self.relog_locked(old, new, guarded, None)
                .await?
                .unwrap_or(Relogged::Nothing)
        };
        if settling == Relogged::Settling {
            self.number_guarded(new, guarded).await?;
        }
        // Rows that take no position, landed under the old `dmId` late.
        self.move_loose(old, new, guarded).await?;
        Ok(settling)
    }

    /// Run [`Messages::relog`] up to `stop` and leave the move there, as
    /// a crash at that point would (for crash tests: running the move again
    /// finishes it).
    pub async fn relog_until(
        &self,
        old: &str,
        new: &str,
        guarded: &[String],
        stop: RelogStop,
    ) -> Result<(), DbError> {
        let (lo, hi) = if old < new { (old, new) } else { (new, old) };
        let _w1 = self.locks.lock(lo).await;
        let _w2 = self.locks.lock(hi).await;
        let _n1 = self.numbering.lock(lo).await;
        let _n2 = self.numbering.lock(hi).await;
        let stop = (stop != RelogStop::Settling).then_some(stop);
        self.relog_locked(old, new, guarded, stop).await.map(drop)
    }

    /// The steps of [`Messages::relog`] under both logs' locks: `None`
    /// when stopped at `stop` ([`Messages::relog_until`]).
    async fn relog_locked(
        &self,
        old: &str,
        new: &str,
        guarded: &[String],
        stop: Option<RelogStop>,
    ) -> Result<Option<Relogged>, DbError> {
        let db = self.store.db();
        let new_state = log::raw_state(db, new).await?;
        if let Some((s, _)) = &new_state
            && s == state::MERGING
        {
            return self.merge_and_settle(old, new, guarded, stop).await;
        }
        match log::raw_state(db, old).await? {
            None => return Ok(Some(Relogged::Nothing)),
            Some((s, _)) if s == state::SETTLING => return Ok(Some(Relogged::Settling)),
            Some((s, last)) if s == state::REKEYED => {
                if !self.has_rows(old, false).await? {
                    return Ok(Some(Relogged::Nothing));
                }
                let set = log::set_state(db, old, state::REKEYED, last, state::MOVING).await?;
                moved_on(set, old, state::REKEYED)?;
            }
            Some((s, _)) if s == state::OPEN => {
                let fenced = self.fence(old, state::MOVING).await?;
                moved_on(fenced, old, state::OPEN)?;
            }
            Some((s, _)) if s == state::MOVING => {}
            Some((s, _)) => {
                return Err(DbError::Decode(format!(
                    "dm log {old}: unexpected state {s:?}"
                )));
            }
        }
        match new_state {
            None => log::create_in(db, new, state::MOVING, guarded).await?,
            Some((s, _)) if s == state::OPEN => {
                let fenced = self.fence(new, state::MOVING).await?;
                moved_on(fenced, new, state::OPEN)?;
            }
            Some((s, _)) if s == state::MOVING => {}
            Some((s, _)) => {
                return Err(DbError::Decode(format!(
                    "dm log {new}: unexpected state {s:?}"
                )));
            }
        }
        if stop == Some(RelogStop::Fenced) {
            return Ok(None);
        }
        let a = self.last_of(new).await?;
        let b = self.last_of(old).await?;
        self.hold_side((new, new), TARGET, a, guarded).await?;
        if stop == Some(RelogStop::TargetHeld) {
            return Ok(None);
        }
        self.hold_side((old, new), MOVED, b, guarded).await?;
        let set = log::set_state(db, new, state::MOVING, 0, state::MERGING).await?;
        moved_on(set, new, state::MOVING)?;
        self.merge_and_settle(old, new, guarded, stop).await
    }

    /// Steps 2 and 3 (module docs).
    async fn merge_and_settle(
        &self,
        old: &str,
        new: &str,
        guarded: &[String],
        stop: Option<RelogStop>,
    ) -> Result<Option<Relogged>, DbError> {
        let db = self.store.db();
        let a = self.last_of(new).await?;
        let b = self.last_of(old).await?;
        let limit = match stop {
            Some(RelogStop::Merging) => Some(0),
            Some(RelogStop::Placed(n)) => Some(n),
            _ => None,
        };
        let last = self.walk((new, guarded), a, b, limit).await?;
        if limit.is_some() {
            return Ok(None);
        }
        self.move_loose(old, new, guarded).await?;
        let tallies = Ql::new("MessageTally.filter(.channel_id == ")
            .str(old)
            .raw(").delete()");
        db.execute(&tallies).await?;
        if let Some((s, _)) = log::raw_state(db, old).await?
            && s == state::MOVING
        {
            let set = log::set_state(db, old, state::MOVING, 0, state::SETTLING).await?;
            moved_on(set, old, state::MOVING)?;
        }
        let generation = log::next_generation(db, old, new).await?;
        let reopened = log::reopen_uncounted(db, new, last, generation).await?;
        moved_on(reopened, new, state::MERGING)?;
        Ok(Some(Relogged::Settling))
    }

    /// Step 4's end: the old log of a settled move is `rekeyed` for good.
    /// Already `rekeyed` (another process ran the same upgrade and got
    /// there first) is done too; [`DbError::Contended`] if the old log is
    /// in any other state: someone else moved it on, and running the move
    /// again resumes.
    pub async fn relogged(&self, old: &str) -> Result<(), DbError> {
        let set = log::set_state(self.store.db(), old, state::SETTLING, 0, state::REKEYED).await?;
        self.reached(set, old, state::SETTLING, state::REKEYED)
            .await
    }

    /// `Ok` if a compare-and-set from `from` to `to` on the log
    /// `channel_id` applied, or failed only because the log is already
    /// `to` (another process running the same step got there first: its
    /// outcome is the one this call was after). `to` is always `rekeyed`,
    /// the end state of both a move and a drop, so "already there" is
    /// "there or later". Otherwise [`DbError::Contended`].
    async fn reached(
        &self,
        applied: bool,
        channel_id: &str,
        from: &str,
        to: &str,
    ) -> Result<(), DbError> {
        if applied {
            return Ok(());
        }
        if let Some((s, _)) = log::raw_state(self.store.db(), channel_id).await?
            && s == to
        {
            return Ok(());
        }
        moved_on(false, channel_id, from)
    }

    /// Drop the conversation `old` (module docs): its log goes `rekeyed`
    /// and its rows are purged, as a deleted channel's are. The rows go
    /// only once this call's compare-and-set took the log `rekeyed`, or
    /// found it so (before, or on a re-read after the compare-and-set
    /// failed: another process dropped it first); otherwise
    /// [`DbError::Contended`].
    pub async fn drop_log(&self, old: &str) -> Result<(), DbError> {
        let _write = self.locks.lock(old).await;
        let _turn = self.numbering.lock(old).await;
        let seen = log::raw_state(self.store.db(), old).await?;
        self.drop_locked(old, seen).await
    }

    /// [`Messages::drop_log`] with the log's state read as `seen`, which
    /// may be stale by now (for race tests: another process moved the log
    /// on after `seen` was read).
    pub async fn drop_log_seen(
        &self,
        old: &str,
        seen: Option<(String, i64)>,
    ) -> Result<(), DbError> {
        let _write = self.locks.lock(old).await;
        let _turn = self.numbering.lock(old).await;
        self.drop_locked(old, seen).await
    }

    /// The steps of [`Messages::drop_log`] under the log's locks.
    async fn drop_locked(&self, old: &str, seen: Option<(String, i64)>) -> Result<(), DbError> {
        let db = self.store.db();
        match seen {
            None => return Ok(()),
            Some((s, _)) if s == state::OPEN => {
                let fenced = self.fence(old, state::REKEYED).await?;
                self.reached(fenced, old, state::OPEN, state::REKEYED)
                    .await?;
            }
            Some((s, _)) if s == state::REKEYED => {
                if !self.has_rows(old, true).await? {
                    return Ok(());
                }
            }
            Some((s, last)) => {
                let set = log::set_state(db, old, &s, last, state::REKEYED).await?;
                self.reached(set, old, &s, state::REKEYED).await?;
            }
        }
        // Markers first: a crash after them leaves the messages, which the
        // next drop finds.
        crate::read_markers::store::MarkerStore::purge_scope(db, old).await?;
        crate::notifications::purge_channel(db, old).await?;
        self.uploads.release_scope(old, self.now()).await?;
        self.store.purge_channel(old).await
    }

    /// Whether a message or a timeline event (or, with `reactions`, a
    /// reaction) is still stored under the log key `old`.
    async fn has_rows(&self, old: &str, reactions: bool) -> Result<bool, DbError> {
        let all = [
            "Message.filter(.channel_id == ",
            "TimelineEvent.filter(.channel_id == ",
            "Reaction.filter(.channel_id == ",
        ];
        let heads = if reactions { &all[..] } else { &all[..2] };
        for head in heads {
            let q = Ql::new(head).str(old).raw(").limit(1)");
            if !self.store.db().fetch::<AnyRow>(&q).await?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The last position the log of `channel_id` handed out, whatever its
    /// state (0 for none).
    async fn last_of(&self, channel_id: &str) -> Result<i64, DbError> {
        Ok(log::raw_state(self.store.db(), channel_id)
            .await?
            .map_or(0, |(_, last)| last))
    }

    /// Take the open log of `channel_id` out of `open`, into `to`, once
    /// its pending create (if any) is settled: whether this call did so
    /// (`false`: it was no longer open, and whoever moved it decides).
    async fn fence(&self, channel_id: &str, to: &str) -> Result<bool, DbError> {
        let db = self.store.db();
        for _ in 0..FENCE_ATTEMPTS {
            let Some(c) = log::read_counts(db, channel_id).await? else {
                return Ok(false);
            };
            if let Some(p) = &c.pending {
                self.settle_pending(channel_id, p).await?;
                continue;
            }
            if log::set_state(db, channel_id, state::OPEN, c.last_seq, to).await? {
                return Ok(true);
            }
        }
        Err(DbError::Contended(format!(
            "dm log {channel_id}: kept changing while a guest upgrade moved it"
        )))
    }

    /// Rows of `old` that hold no position (reactions and upload uses)
    /// follow it to `new`, one at a time: each is an update of the one row
    /// its `@unique` key selects, guarded on `guarded` (`Ql::update_one`).
    async fn move_loose(&self, old: &str, new: &str, guarded: &[String]) -> Result<(), DbError> {
        let db = self.store.db();
        for (table, scope, set) in LOOSE {
            loop {
                let read = Ql::new(table)
                    .raw(".filter(")
                    .append(&Ql::new(scope).str(old))
                    .raw(").limit(")
                    .int(BATCH)
                    .raw(")");
                let rows = db.fetch::<KeyRow>(&read).await?;
                if rows.is_empty() {
                    break;
                }
                stream::iter(rows)
                    .map(|row| async move {
                        let filter = Ql::new(".key == ")
                            .str(&row.data.key)
                            .append(&Ql::new(" && ").raw(scope).str(old));
                        let q = Ql::update_one(table, filter, Ql::new(set).str(new))
                            .guarded_on_all(guarded);
                        db.write_one_object(&q).await.map(drop)
                    })
                    .buffer_unordered(WRITES)
                    .try_collect::<Vec<()>>()
                    .await?;
            }
        }
        Ok(())
    }

    /// Step 1 for one side: every message at positions `1..=last` of
    /// `from` moves to its placeholder of side `tag` in `new`, guarded on
    /// `guarded`, and every timeline event there is deleted.
    async fn hold_side(
        &self,
        (from, new): (&str, &str),
        tag: char,
        last: i64,
        guarded: &[String],
    ) -> Result<(), DbError> {
        let db = self.store.db();
        let mut start = 1;
        while start <= last {
            let end = last.min(start + BATCH - 1);
            let keys: Vec<String> = (start..=end).map(|s| position(from, s)).collect();
            let messages: Vec<MovingMessage> =
                lookup(db, "Message.filter(", ".pos == ", &keys).await?;
            stream::iter(messages)
                .map(|m| self.hold_message((from, new), tag, m, guarded))
                .buffer_unordered(WRITES)
                .try_collect::<Vec<()>>()
                .await?;
            let events: Vec<MovingEvent> =
                lookup(db, "TimelineEvent.filter(", ".pos == ", &keys).await?;
            // An edit or a delete takes no position in the merged log: the
            // message's row already stands as it left it (module docs).
            stream::iter(events)
                .map(|e| async move {
                    let q = Ql::new("TimelineEvent.filter(.pos == ")
                        .str(&position(from, e.seq))
                        .raw(").delete()");
                    db.execute(&q).await
                })
                .buffer_unordered(WRITES)
                .try_collect::<Vec<()>>()
                .await?;
            start = end + 1;
        }
        Ok(())
    }

    /// Step 1 for one message: its placeholder position and author
    /// ordinal, and its keys re-keyed to `new`. Its keys store its author,
    /// who may be a local guest, and it moves into a conversation with
    /// `guarded`: an update of the one row its `@unique` id selects, while
    /// it still holds the position read (`Ql::update_one`).
    async fn hold_message(
        &self,
        (from, new): (&str, &str),
        tag: char,
        m: MovingMessage,
        guarded: &[String],
    ) -> Result<(), DbError> {
        let db = self.store.db();
        let id = m.message_id.as_str();
        let cleared = format!("m {id}");
        let client_key = match m.client_key.strip_prefix(&format!("c {from} ")) {
            Some(rest) => format!("c {new} {rest}"),
            None => m.client_key.clone(),
        };
        let foreign = m.foreign_parent.as_deref().and_then(|f| {
            f.strip_prefix(&format!("{from} "))
                .map(|rest| format!("{new} {rest}"))
        });
        let write = |client_key: &str| {
            let filter = Ql::new(".message_id == ")
                .str(id)
                .raw(" && .pos == ")
                .str(&position(from, m.seq));
            let set = Ql::new("channel_id: ")
                .str(new)
                .raw(", pos: ")
                .str(&placeholder(new, tag, m.seq))
                .raw(", client_key: ")
                .names(&m.author)
                .str(client_key)
                .raw(", author_n: -1, apos: ")
                .names(&m.author)
                .str(&held_apos(new, &m.author, id));
            let set = match &foreign {
                Some(f) => set.raw(", foreign_parent: ").str(f),
                None => set,
            };
            Ql::update_one("Message", filter, set).guarded_on_all(guarded)
        };
        match db.write_one_object(&write(&client_key)).await {
            Ok(_) => Ok(()),
            // Its author used the same `clientMessageId` in the merged
            // log: cleared (§4.8.1).
            Err(DbError::Conflict(_)) => db.write_one_object(&write(&cleared)).await.map(drop),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{held_apos, placeholder};

    #[test]
    fn placeholders_are_never_positions_or_ordinals() {
        let p = placeholder("dm_x", 't', 7);
        assert_eq!(p, "dm_x:~t7");
        assert!(super::super::store::position_n("dm_x", &p).is_none());
        let a = held_apos("dm_x", "ada@a.example", "msg_1");
        assert!(a.rsplit(' ').next().unwrap().parse::<i64>().is_err());
    }
}
