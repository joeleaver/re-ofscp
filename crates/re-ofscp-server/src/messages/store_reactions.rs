//! Reactions in rhypedb (`Reaction` in `schema.rhype`). A message's
//! reactions sit at positions 1, 2, 3… under it (`rpos`), taken from the
//! message's `reaction_seq` counter, so the reaction listing pages like
//! history does. At most one reaction per (message, author, key) (§7.1):
//! the `@unique` `key` column enforces it.

use std::collections::HashMap;

use ofscp_core::{Actor, LocalId};
use serde::Deserialize;

use super::model::StoredReaction;
use super::store::{MessageStore, position, position_n};
use crate::db::lookup::lookup;
use crate::db::{DbError, Ql};
use crate::timefmt;

#[derive(Deserialize)]
struct ReactionRow {
    rpos: String,
    reaction_id: String,
    message_id: String,
    author: String,
    rkey: String,
    unicode: String,
    image: String,
    created_at: String,
}

impl ReactionRow {
    fn decode(self) -> Result<StoredReaction, DbError> {
        let bad =
            |what: &str| DbError::Decode(format!("reaction {}: bad {what}", self.reaction_id));
        let n = position_n(&self.message_id, &self.rpos).ok_or_else(|| bad("rpos"))?;
        Ok(StoredReaction {
            id: LocalId::new(&self.reaction_id).map_err(|_| bad("id"))?,
            message_id: LocalId::new(&self.message_id).map_err(|_| bad("message_id"))?,
            author: Actor::parse_canonical(&self.author).map_err(|_| bad("author"))?,
            n,
            unicode: (!self.unicode.is_empty()).then_some(self.unicode),
            image: (!self.image.is_empty()).then_some(self.image),
            key: self.rkey,
            created_at: timefmt::parse_timestamp(&self.created_at)
                .ok_or_else(|| bad("created_at"))?,
        })
    }
}

/// The unique key of `author`'s reaction `key` on `message_id`.
fn reaction_key(message_id: &LocalId, author: &Actor, key: &str) -> String {
    format!("{message_id} {author} {key}")
}

/// A reaction about to be written.
#[derive(Debug, Clone)]
pub struct NewReaction<'a> {
    /// Its id (`rct_…`), minted before it is written so that an upload its
    /// image references can be claimed for it first.
    pub id: &'a str,
    /// The message it is on.
    pub message_id: &'a LocalId,
    /// The message's channel.
    pub channel_id: &'a str,
    /// The channel's group.
    pub group_id: &'a str,
    /// Its position among the message's reactions.
    pub n: i64,
    /// Who reacted.
    pub author: &'a Actor,
    /// Which reaction.
    pub key: &'a str,
    /// Its emoji, if given.
    pub unicode: Option<&'a str>,
    /// Its picture, if given.
    pub image: Option<&'a str>,
    /// Now (unix seconds).
    pub now: i64,
    /// What its create is guarded on (`Ql::guarded_on`; `ScopedLog`).
    pub guarded: &'a [String],
}

impl MessageStore {
    /// `author`'s reaction `key` on `message_id`, if any.
    pub async fn reaction(
        &self,
        message_id: &LocalId,
        author: &Actor,
        key: &str,
    ) -> Result<Option<StoredReaction>, DbError> {
        let q = Ql::new("Reaction.filter(.key == ")
            .str(&reaction_key(message_id, author, key))
            .raw(")");
        match self.db.fetch::<ReactionRow>(&q).await?.into_iter().next() {
            Some(r) => r.data.decode().map(Some),
            None => Ok(None),
        }
    }

    /// Write a reaction. `Conflict` when the author already holds it.
    pub async fn insert_reaction(&self, r: &NewReaction<'_>) -> Result<StoredReaction, DbError> {
        let q = Ql::new("Reaction.create({ key: ")
            .guarded_on_all(r.guarded)
            .str(&reaction_key(r.message_id, r.author, r.key))
            .raw(", rpos: ")
            .str(&position(r.message_id.as_str(), r.n))
            .raw(", reaction_id: ")
            .str(r.id)
            .raw(", message_id: ")
            .str(r.message_id.as_str())
            .raw(", channel_id: ")
            .str(r.channel_id)
            .raw(", group_id: ")
            .str(r.group_id)
            .raw(", author: ")
            .actor(&r.author.to_string())
            .raw(", rkey: ")
            .str(r.key)
            .raw(", unicode: ")
            .str(r.unicode.unwrap_or_default())
            .raw(", image: ")
            .str(r.image.unwrap_or_default())
            .raw(", created_at: ")
            .unix_seconds(r.now)
            .raw(" })");
        self.db.write_one::<ReactionRow>(&q).await?.data.decode()
    }

    /// Delete reaction `id`, as [`MessageStore::reaction`] found it.
    ///
    /// rhypedb's `delete` reports nothing about what it removed, so the
    /// caller reads the row first and then deletes it by its id. Callers
    /// hold the channel's lock, so within this process one of two
    /// concurrent removes finds the row; across processes both may, and
    /// both report a removal (the `reaction.removed` they fan out is
    /// idempotent).
    pub async fn delete_reaction(&self, id: &LocalId) -> Result<(), DbError> {
        let q = Ql::new("Reaction.filter(.reaction_id == ")
            .str(id.as_str())
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// The reactions of each of `messages` (id and `reaction_seq`) that has
    /// at most `cap` of them, by message id, in no particular order. A
    /// message with none, or with more than `cap`, is left out. Bounded:
    /// a message whose counter is at most `cap` is read by its positions,
    /// all such together in batched point lookups; one past it by an
    /// indexed read of at most `cap + 1` rows.
    pub async fn reactions_of(
        &self,
        messages: &[(LocalId, i64)],
        cap: usize,
    ) -> Result<HashMap<LocalId, Vec<StoredReaction>>, DbError> {
        let limit = i64::try_from(cap).unwrap_or(i64::MAX);
        let mut keys = Vec::new();
        let mut out: HashMap<LocalId, Vec<StoredReaction>> = HashMap::new();
        for (id, seq) in messages {
            if *seq <= 0 {
                continue;
            }
            if *seq <= limit {
                keys.extend((1..=*seq).map(|n| position(id.as_str(), n)));
                continue;
            }
            let q = Ql::new("Reaction.filter(.message_id == ")
                .str(id.as_str())
                .raw(").limit(")
                .uint(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1))
                .raw(")");
            let rows = self.db.fetch::<ReactionRow>(&q).await?;
            if !rows.is_empty() && rows.len() <= cap {
                let found = rows
                    .into_iter()
                    .map(|r| r.data.decode())
                    .collect::<Result<Vec<_>, _>>()?;
                out.insert(id.clone(), found);
            }
        }
        let rows: Vec<ReactionRow> =
            lookup(&self.db, "Reaction.filter(", ".rpos == ", &keys).await?;
        for row in rows {
            let r = row.decode()?;
            out.entry(r.message_id.clone()).or_default().push(r);
        }
        Ok(out)
    }

    /// The reactions at positions `ns` of `message_id`.
    pub async fn reactions_at(
        &self,
        message_id: &LocalId,
        ns: &[i64],
    ) -> Result<Vec<(i64, StoredReaction)>, DbError> {
        let keys: Vec<String> = ns
            .iter()
            .map(|n| position(message_id.as_str(), *n))
            .collect();
        let rows: Vec<ReactionRow> =
            lookup(&self.db, "Reaction.filter(", ".rpos == ", &keys).await?;
        rows.into_iter()
            .map(|r| r.decode().map(|x| (x.n, x)))
            .collect()
    }
}
