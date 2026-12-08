//! Moving one author's channel messages to another: a guest upgrade
//! (§4.8.1 claim and merge; docs/decisions/0032).
//!
//! A message's author is part of three derived values: its idempotency key
//! (`client_key`, §7.1), its ordinal among its author's messages
//! (`author_n`, `apos`) and its author's tally (docs/decisions/0022). A
//! merge interleaves the guest's messages with the target's, so the
//! target's ordinals must be renumbered, not renamed. This reuses the
//! numbering of channels from before ordinals (`numbering.rs`), whose every
//! value depends only on the messages stored:
//!
//! 1. Under the channel's write lock and numbering lock, settle a pending
//!    create and mark the log uncounted ([`log::mark_uncounted`]): creates
//!    are refused, and every reader numbers the channel first.
//! 2. Give each of the target's messages a placeholder ordinal (`author_n`
//!    −1, an `apos` no lookup asks for), so renumbering never meets a
//!    `@unique` `apos` still held by a message that is about to move.
//! 3. Rewrite each of the guest's messages: author, placeholder ordinal,
//!    and its `client_key` re-keyed to the target, or cleared (`m {id}`)
//!    when the target already used that `clientMessageId` in the channel
//!    (§4.8.1: re-keyed messages are never dropped).
//! 4. Number the channel ([`Messages::number`]): every message gets its
//!    ordinals afresh, the target's tally becomes the sum, and the log is
//!    counted again.
//! 5. Delete the guest's tally, the record that the channel still had work.
//!
//! Every step is idempotent and a crash anywhere is finished by running it
//! again: until step 5, the guest's tally still names the channel
//! ([`Messages::channels_of_author`]). A numbering that runs between steps
//! (a reader's) writes values from what is stored, and step 4 rewrites
//! whatever it got from a half-done state. A claim takes the same path:
//! its target has no messages, so step 2 does nothing.

use futures_util::stream::{self, StreamExt, TryStreamExt};
use re_ofscp_types::Actor;
use serde::Deserialize;

use super::store::author_position;
use super::{Messages, log, tally};
use crate::db::lookup::lookup;
use crate::db::{DbError, Ql};

/// Messages rewritten per read of the guest's remaining ones.
const BATCH: u64 = 100;
/// Messages rewritten at once.
const WRITES: usize = 16;
/// Attempts at settling and uncounting a log that keeps changing.
const UNCOUNT_ATTEMPTS: usize = 32;

#[derive(Deserialize)]
struct MovingRow {
    message_id: String,
    client_key: String,
}

#[derive(Deserialize)]
struct IdRow {
    message_id: String,
}

/// What a channel's log said when the move began.
enum Log {
    /// Open and now uncounted: the move goes on.
    Ready,
    /// Closed or absent: the channel was deleted, and its messages and
    /// tallies are being purged.
    Gone,
}

/// The `apos` a message holds while its author's ordinals are renumbered:
/// not a number, so no lookup by ordinal ever asks for it, and unique.
fn placeholder(channel_id: &str, author: &str, message_id: &str) -> String {
    format!("{channel_id} {author} ~{message_id}")
}

impl Messages {
    /// The channels where `author` still has messages to move.
    pub async fn channels_of_author(&self, author: &Actor) -> Result<Vec<String>, DbError> {
        tally::channels_of(self.store.db(), &author.to_string()).await
    }

    /// Move every message of `from` in `channel_id` to `to` (module docs).
    pub async fn move_author(
        &self,
        channel_id: &str,
        from: &Actor,
        to: &Actor,
    ) -> Result<(), DbError> {
        let db = self.store.db();
        let (from, to) = (from.to_string(), to.to_string());
        let _write = self.locks.lock(channel_id).await;
        {
            let _turn = self.numbering.lock(channel_id).await;
            if let Log::Gone = self.uncount(channel_id).await? {
                return tally::delete(db, channel_id, &from).await;
            }
            self.hold_ordinals(channel_id, &to).await?;
            self.rewrite_authors(channel_id, &from, &to).await?;
        }
        self.number(channel_id).await?;
        tally::delete(db, channel_id, &from).await
    }

    /// Step 1: settle a pending create and mark the log uncounted.
    async fn uncount(&self, channel_id: &str) -> Result<Log, DbError> {
        let db = self.store.db();
        for _ in 0..UNCOUNT_ATTEMPTS {
            let Some(counts) = log::read_counts(db, channel_id).await? else {
                return Ok(Log::Gone);
            };
            if let Some(p) = &counts.pending {
                self.settle_pending(channel_id, p).await?;
                continue;
            }
            if counts.messages.is_none() {
                return Ok(Log::Ready);
            }
            if log::mark_uncounted(db, channel_id, counts.last_seq).await? {
                return Ok(Log::Ready);
            }
        }
        Err(DbError::Contended(format!(
            "channel log {channel_id}: kept changing while a guest upgrade moved messages"
        )))
    }

    /// Step 2: give each of `author`'s numbered messages a placeholder
    /// ordinal. Those already holding one are not found by ordinal, and
    /// need nothing.
    async fn hold_ordinals(&self, channel_id: &str, author: &str) -> Result<(), DbError> {
        let db = self.store.db();
        let count = tally::get(db, channel_id, author).await?;
        let keys: Vec<String> = (1..=count)
            .map(|n| author_position(channel_id, author, n))
            .collect();
        let rows: Vec<IdRow> = lookup(db, "Message.filter(", ".apos == ", &keys).await?;
        stream::iter(rows)
            .map(|row| async move {
                let q = Ql::new("Message.filter(.message_id == ")
                    .str(&row.message_id)
                    .raw(").update({ author_n: -1, apos: ")
                    .str(&placeholder(channel_id, author, &row.message_id))
                    .raw(" })");
                db.write_one_object(&q).await.map(drop)
            })
            .buffer_unordered(WRITES)
            .try_collect::<Vec<()>>()
            .await?;
        Ok(())
    }

    /// Step 3: rewrite every message of `from` in the channel to `to`, a
    /// batch at a time: each one rewritten no longer matches the read.
    async fn rewrite_authors(&self, channel_id: &str, from: &str, to: &str) -> Result<(), DbError> {
        let db = self.store.db();
        let read = Ql::new("Message.filter(.channel_id == ")
            .str(channel_id)
            .raw(" && .author == ")
            .str(from)
            .raw(").limit(")
            .uint(BATCH)
            .raw(")");
        loop {
            let rows = db.fetch::<MovingRow>(&read).await?;
            if rows.is_empty() {
                return Ok(());
            }
            stream::iter(rows)
                .map(|row| self.rewrite_author(channel_id, from, to, row.data))
                .buffer_unordered(WRITES)
                .try_collect::<Vec<()>>()
                .await?;
        }
    }

    /// Rewrite one message of `from` to `to`. Its `client_key` is re-keyed
    /// to `to`; if `to` already holds that key in the channel, the moved
    /// message's `clientMessageId` is cleared instead (§4.8.1).
    async fn rewrite_author(
        &self,
        channel_id: &str,
        from: &str,
        to: &str,
        row: MovingRow,
    ) -> Result<(), DbError> {
        let db = self.store.db();
        let id = row.message_id.as_str();
        let cleared = format!("m {id}");
        let prefix = format!("c {channel_id} {from} ");
        let rekeyed = row
            .client_key
            .strip_prefix(&prefix)
            .map(|cmid| format!("c {channel_id} {to} {cmid}"));
        let write = |client_key: &str| {
            Ql::new("Message.filter(.message_id == ")
                .str(id)
                .raw(" && .author == ")
                .str(from)
                .raw(").update({ author: ")
                .str(to)
                .raw(", client_key: ")
                .str(client_key)
                .raw(", author_n: -1, apos: ")
                .str(&placeholder(channel_id, to, id))
                .raw(" })")
        };
        match rekeyed {
            Some(key) => match db.write_one_object(&write(&key)).await {
                Ok(_) => Ok(()),
                // The target sent the same `clientMessageId` here: clear
                // the moved message's.
                Err(DbError::Conflict(_)) => db.write_one_object(&write(&cleared)).await.map(drop),
                Err(e) => Err(e),
            },
            // No `clientMessageId` ("m {id}"), or a key of another form: kept.
            None => {
                let kept = if row.client_key.starts_with("c ") {
                    cleared
                } else {
                    row.client_key
                };
                db.write_one_object(&write(&kept)).await.map(drop)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::placeholder;

    #[test]
    fn a_placeholder_is_never_an_ordinal_position() {
        let p = placeholder("chn_1", "ada@a.example", "msg_9");
        assert_eq!(p, "chn_1 ada@a.example ~msg_9");
        let n = p.rsplit(' ').next().unwrap();
        assert!(n.parse::<i64>().is_err());
    }
}
