//! Reactions embedded in a conversation's history (spec §7.4 *Reactions,
//! replies & typing*: a provider MAY embed them; §7.1 *Reads and live
//! events together*; docs/decisions/0036).
//!
//! In `GET /api/dms/{dmId}/messages`, each message carries a `reactions`
//! array of its `Reaction` objects ordered by `createdAt` (then by the
//! order they were added), omitted when empty. The array is a read of the
//! message's reactions, so it is either all of them or absent: a message
//! with more than [`INLINE_REACTIONS`] leaves it out, and the client reads
//! the `…/reactions` listing, as the spec allows (a message without the
//! array says nothing about its reactions). Single-message reads and the
//! reply listing do not embed them: the spec offers the array in history
//! only. Live changes still arrive as `dm.reaction` events.

use ofscp_core::Actor;
use ofscp_core::wire::{Paged, Reaction, TimelineItem};
use serde::Serialize;

use super::{DmError, Dms};
use crate::messages::Scope;
use crate::query::QueryParams;

/// Most reactions a message embeds; one with more embeds none.
pub const INLINE_REACTIONS: usize = 50;

/// One message of a conversation's history, with its reactions.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DmHistoryItem {
    /// The message.
    #[serde(flatten)]
    pub item: TimelineItem,
    /// Its reactions, by `createdAt`; omitted when there are none or too
    /// many to embed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reactions: Vec<Reaction>,
}

/// `GET /api/dms/{dmId}/messages`: one page of history (§7.2), each
/// message with its reactions inline.
pub type DmHistoryPage = Paged<DmHistoryItem>;

impl Dms {
    /// `GET /api/dms/{raw}/messages`.
    pub async fn history(
        &self,
        caller: &Actor,
        raw: &str,
        query: &QueryParams,
    ) -> Result<DmHistoryPage, DmError> {
        let (dm_id, _) = self.conversation(caller, raw).await?;
        let scope = Scope::dm(dm_id);
        let (messages, page) = self
            .messages
            .in_scope(&scope)
            .history_messages(query)
            .await?;
        let counters: Vec<_> = messages
            .iter()
            .map(|m| (m.id.clone(), m.reaction_seq))
            .collect();
        let mut reactions = self
            .messages
            .store()
            .reactions_of(&counters, INLINE_REACTIONS)
            .await?;
        let items = messages
            .into_iter()
            .map(|m| {
                let mut held = reactions.remove(&m.id).unwrap_or_default();
                held.sort_by_key(|r| (r.created_at, r.n));
                DmHistoryItem {
                    item: TimelineItem::Message(Box::new(m.to_wire())),
                    reactions: held.iter().map(|r| r.to_wire()).collect(),
                }
            })
            .collect();
        Ok(Paged { items, page })
    }
}
