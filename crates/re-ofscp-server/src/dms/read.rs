//! Reading a conversation (§7.4 *Listing & reading*, *Reactions, replies
//! & typing*): its history, one message, a message's replies and its
//! reactions, as this provider holds them. Each answers `404` first for a
//! caller who is not a participant, exactly as for a `dmId` it does not
//! know (§7.4 *Non-participants answer as unknown*), then checks the
//! query (§2.5).

use ofscp_core::wire::{Message, MessagesPage, Paged, Reaction};
use ofscp_core::{Actor, Authority};

use super::{DmError, Dms};
use crate::messages::{MessageError, Scope};
use crate::query::QueryParams;

/// The `404` of a message this conversation does not hold here.
const NO_MESSAGE: &str = "no such message in this conversation";

impl Dms {
    /// `GET /api/dms/{raw}/messages`.
    pub async fn history(
        &self,
        caller: &Actor,
        raw: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, DmError> {
        let (dm_id, _) = self.conversation(caller, raw).await?;
        let scope = Scope::dm(dm_id);
        Ok(self.messages.in_scope(&scope).history(query).await?)
    }

    /// `GET /api/dms/{raw}/messages/{message_id}`: tombstones too.
    pub async fn message(
        &self,
        caller: &Actor,
        raw: &str,
        message_id: &str,
    ) -> Result<Message, DmError> {
        let (dm_id, _) = self.conversation(caller, raw).await?;
        let scope = Scope::dm(dm_id);
        match self.messages.in_scope(&scope).message(message_id).await {
            Ok(m) => Ok(m.to_wire()),
            Err(MessageError::NotFound(_)) => Err(DmError::NotFound(NO_MESSAGE)),
            Err(e) => Err(e.into()),
        }
    }

    /// `GET /api/dms/{raw}/messages/{message_id}/replies?provider=…`
    /// (§7.4 *Replies*): the replies this provider holds to message
    /// `message_id` of `provider` (this one when absent). For a parent
    /// held here that is `404` when there is no such message; for one held
    /// elsewhere the parent is not looked up, and the page may be empty.
    pub async fn replies(
        &self,
        caller: &Actor,
        raw: &str,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<MessagesPage, DmError> {
        let (dm_id, _) = self.conversation(caller, raw).await?;
        // `provider` decides which parent is meant, so it is read before
        // the parent's `404`.
        let params = query
            .defined(&["provider"])
            .map_err(|e| DmError::Invalid(e.to_string()))?;
        let provider = match params.get("provider") {
            Some(p) => Some(Authority::parse_canonical(p).map_err(|_| {
                DmError::Invalid("`provider` must be a canonical authority".to_owned())
            })?),
            None => None,
        };
        let scope = Scope::dm(dm_id);
        let log = self.messages.in_scope(&scope);
        let page = match provider {
            Some(p) if p != self.home => log.foreign_replies(&p, message_id, query).await,
            _ => log.replies(message_id, query).await,
        };
        match page {
            Ok(page) => Ok(page),
            Err(MessageError::NotFound(_)) => Err(DmError::NotFound(NO_MESSAGE)),
            Err(e) => Err(e.into()),
        }
    }

    /// `GET /api/dms/{raw}/messages/{message_id}/reactions`.
    pub async fn reactions(
        &self,
        caller: &Actor,
        raw: &str,
        message_id: &str,
        query: &QueryParams,
    ) -> Result<Paged<Reaction>, DmError> {
        let (dm_id, _) = self.conversation(caller, raw).await?;
        let scope = Scope::dm(dm_id);
        match self
            .messages
            .in_scope(&scope)
            .reactions(message_id, query)
            .await
        {
            Ok(page) => Ok(page),
            Err(MessageError::NotFound(_)) => Err(DmError::NotFound(NO_MESSAGE)),
            Err(e) => Err(e.into()),
        }
    }
}
