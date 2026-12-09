//! Reading a [`ScopedLog`] (§7.2): history, replies and reaction listings,
//! paged, and the timeline after a resume cursor (§7.1 "Resuming after a
//! disconnect"), once the caller has decided the reader may read the log
//! (`scoped.rs`).

use std::collections::HashMap;

use ofscp_core::Authority;
use ofscp_core::wire::{MessagesPage, Page, Paged, Reaction, TimelineItem};

use super::error::MessageError;
use super::fanout::Live;
use super::model::StoredMessage;
use super::pager::{self, CursorKind, Mark, PageRequest};
use super::scoped::{ScopedLog, foreign_parent_key};
use super::store::{StoredEvent, event_kind};
use super::{MAX_REPLAY, log};
use crate::query::QueryParams;

/// What a timeline position replays as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayKind {
    /// A create.
    Created,
    /// An edit.
    Updated,
    /// A delete.
    Deleted,
}

/// One replayed timeline position: the message as it stands now.
#[derive(Debug, Clone, PartialEq)]
pub struct Replayed {
    /// The position.
    pub pos: i64,
    /// The log's generation (`pager::Mark`).
    pub generation: i64,
    /// What landed there.
    pub kind: ReplayKind,
    /// The message, as it stands now.
    pub message: StoredMessage,
}

impl Replayed {
    /// Its live event, with its own cursor (`fanout.rs`).
    pub fn live(&self) -> Live {
        let pos = Some(Mark {
            seq: self.pos,
            generation: self.generation,
        });
        let m = &self.message;
        match self.kind {
            ReplayKind::Created => Live::created(m, pos),
            ReplayKind::Updated => Live::updated(m, pos),
            ReplayKind::Deleted => Live::deleted(m, pos),
        }
    }
}

impl ScopedLog<'_> {
    /// One page of the log's messages, tombstones included, in timeline
    /// order. `query` is checked here, so a caller answers any `404`
    /// first (§2.5).
    pub async fn history(&self, query: &QueryParams) -> Result<MessagesPage, MessageError> {
        Ok(page(self.history_walk(query).await?))
    }

    /// [`Self::history`]'s page as stored messages, in the same order,
    /// for a caller that adds to each (a DM's inline reactions, §7.4).
    pub async fn history_messages(
        &self,
        query: &QueryParams,
    ) -> Result<(Vec<StoredMessage>, Page), MessageError> {
        let walked = self.history_walk(query).await?;
        Ok((
            walked.items.into_iter().map(|(_, m)| m).collect(),
            walked.page,
        ))
    }

    async fn history_walk(
        &self,
        query: &QueryParams,
    ) -> Result<pager::Walked<StoredMessage>, MessageError> {
        let key = self.scope.log_key();
        let store = &self.messages.store;
        let log = log::read(store.db(), key).await?;
        // A cursor of another generation of the log is not one it issued:
        // its positions were handed out afresh since (`log_moves.rs`).
        let kind = CursorKind::Timeline(log.generation());
        let req = PageRequest::from_query(kind, query)?;
        Ok(pager::walk(kind, req, log.last(), |positions| async move {
            store.at_positions(key, &positions).await
        })
        .await?)
    }

    /// One page of message `message_id`'s replies, in the order they were
    /// written: `404` if the log holds no such message.
    pub async fn replies(
        &self,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, MessageError> {
        let parent = self.message(message_id).await?;
        // The parameters are checked after any `404` (§2.5).
        let req = PageRequest::from_query(CursorKind::Replies, query)?;
        let store = &self.messages.store;
        let id = &parent.id;
        let walked = pager::walk(
            CursorKind::Replies,
            req,
            parent.reply_seq,
            |ns| async move { store.replies_at(id, &ns).await },
        )
        .await?;
        Ok(page(walked))
    }

    /// One page of the log's replies to message `id` held by another
    /// provider, `provider` (a DM reply's foreign parent, §7.4 *Replies*;
    /// docs/decisions/0036), in the log's timeline order: the parent is
    /// not looked up, so no parent is no error, only an empty page.
    /// Such replies are top-level rows, so they page in the timeline's
    /// cursor space, as §7.4 has them ordered.
    pub async fn foreign_replies(
        &self,
        provider: &Authority,
        id: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, MessageError> {
        let log = log::read(self.messages.store.db(), self.scope.log_key()).await?;
        let kind = CursorKind::Timeline(log.generation());
        let req = PageRequest::from_query(kind, query)?;
        let key = foreign_parent_key(self.scope.log_key(), provider, id);
        let found: Vec<(i64, StoredMessage)> = self
            .messages
            .store
            .foreign_replies(&key)
            .await?
            .into_iter()
            .filter(|m| m.scope == *self.scope)
            .map(|m| (m.seq, m))
            .collect();
        let walked = pager::page_of(kind, req, found);
        Ok(page(walked))
    }

    /// One page of message `message_id`'s reactions, in the order they
    /// were added: `404` if the log holds no such message.
    pub async fn reactions(
        &self,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<Paged<Reaction>, MessageError> {
        let message = self.message(message_id).await?;
        // The parameters are checked after any `404` (§2.5).
        let req = PageRequest::from_query(CursorKind::Reactions, query)?;
        let store = &self.messages.store;
        let id = &message.id;
        let walked = pager::walk(
            CursorKind::Reactions,
            req,
            message.reaction_seq,
            |ns| async move { store.reactions_at(id, &ns).await },
        )
        .await?;
        Ok(Paged {
            items: walked.items.into_iter().map(|(_, r)| r.to_wire()).collect(),
            page: walked.page,
        })
    }

    /// The timeline positions after `since`, oldest first, each with the
    /// message as it stands now (decision 0017, "Resume"). Positions
    /// nothing landed on, and events of a kind this version does not
    /// write, are skipped. `None` when the resume is truncated: `since`
    /// is of another generation of the log, which no longer places it
    /// (§7.4 *Cursors across a merge*, lost-conn/ofscp#78), or past the
    /// end, or more than [`MAX_REPLAY`] positions follow it.
    pub async fn replay_after(&self, since: Mark) -> Result<Option<Vec<Replayed>>, MessageError> {
        let (key, store) = (self.scope.log_key(), &self.messages.store);
        let log = log::read(store.db(), key).await?;
        let (after, last, generation) = (since.seq, log.last(), log.generation());
        if since.generation != generation || after > last || last - after > MAX_REPLAY {
            return Ok(None);
        }
        let positions: Vec<i64> = (after + 1..=last).collect();
        if positions.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut created: HashMap<i64, StoredMessage> = store
            .at_positions(key, &positions)
            .await?
            .into_iter()
            .collect();
        let events: Vec<StoredEvent> = store.events_at(key, &positions).await?;
        let mut ids: Vec<String> = events.iter().map(|e| e.message_id.clone()).collect();
        ids.sort();
        ids.dedup();
        let current: HashMap<String, StoredMessage> = store
            .by_ids(&ids)
            .await?
            .into_iter()
            .map(|m| (m.id.as_str().to_owned(), m))
            .collect();
        let events: HashMap<i64, StoredEvent> = events.into_iter().map(|e| (e.seq, e)).collect();
        let mut out = Vec::new();
        for pos in positions {
            // Both lookups read the messages as they stand now.
            if let Some(message) = created.remove(&pos) {
                out.push(Replayed {
                    pos,
                    generation,
                    kind: ReplayKind::Created,
                    message,
                });
            } else if let Some(e) = events.get(&pos)
                && let Some(kind) = replayed_kind(e)
                && let Some(m) = current.get(e.message_id.as_str())
            {
                out.push(Replayed {
                    pos,
                    generation,
                    kind,
                    message: m.clone(),
                });
            }
        }
        Ok(Some(out))
    }
}

/// What an edit or delete replays as. An event of a kind this version
/// does not write replays as nothing.
fn replayed_kind(e: &StoredEvent) -> Option<ReplayKind> {
    match e.kind.as_str() {
        event_kind::UPDATED => Some(ReplayKind::Updated),
        event_kind::DELETED => Some(ReplayKind::Deleted),
        _ => None,
    }
}

fn page(walked: pager::Walked<StoredMessage>) -> MessagesPage {
    MessagesPage {
        items: walked
            .items
            .into_iter()
            .map(|(_, m)| TimelineItem::Message(Box::new(m.to_wire())))
            .collect(),
        page: walked.page,
    }
}
