//! Changing what a conversation holds here (spec §7.4 *Write paths*,
//! *Edits & deletes*, *Reactions*; §6.9; lost-conn/ofscp#76): editing and
//! deleting a message, and adding and removing a reaction, under
//! `/api/dms/{dmId}/messages/{messageId}…` and the same path under
//! `/api/federation/dms`, which answer alike.
//!
//! The checks run in this order, and the first that fails answers:
//!
//! 1. the caller is a participant (`404`, as for an unknown `dmId`);
//! 2. the message is held here (`404`; a tombstone is `404` for an edit or
//!    a reaction add);
//! 3. the caller is its author (`403`), and for an edit the edit window
//!    is open (`403`);
//! 4. the body, or the reaction's key and body (`400`);
//! 5. for a reaction add, one the caller already holds answers `200` with
//!    it and emits nothing, whatever consent would decide;
//! 6. consent (`403` `dm_refused` or `dm_request_pending`), for an edit or
//!    a reaction add only, and only when the other participant is a user
//!    of this provider (a remote participant's consent is their
//!    provider's to apply, to what it holds);
//! 7. the change, emitting `dm.message` or `dm.reaction`.
//!
//! Steps 2 to 7 run under the log's lock (`messages::ScopedLog`), and the
//! whole under the conversation's lock, so a consent change cannot land
//! between the gate and the change it allowed. A delete and a reaction
//! remove are never refused by consent (§6.9: a sender can always
//! retract).

use futures_util::future::BoxFuture;
use ofscp_core::wire::ReactionPut;
use ofscp_core::{Actor, DmId};
use serde_json::Value;

use super::gate::Verdict;
use super::store::Consent;
use super::{DmError, Dms};
use crate::messages::model::StoredMessage;
use crate::messages::validate::Invalid;
use crate::messages::{Added, Deleted, MessageError, Refusal, Scope, WriteGate};

/// The `404` of a message this conversation does not hold here.
const NO_MESSAGE: &str = "no such message in this conversation";
/// The `403` of a delete by the other participant (§7.4 *Write paths*:
/// a DM has no `moderate`).
const NOT_AUTHOR: &str = "only the author may delete a direct message";

/// Which write a [`ConsentGate`] guards: they refuse differently (§6.9).
#[derive(Clone, Copy)]
enum Write {
    /// An edit: refused only where a DM would be (`dm_refused`).
    Edit,
    /// A reaction add: refused too where a DM would be a request
    /// (`dm_request_pending`).
    React,
}

/// The consent check of a write by `actor` in `dm_id`, whose other
/// participant is `other` (module docs, step 6).
struct ConsentGate<'a> {
    dms: &'a Dms,
    actor: &'a Actor,
    dm_id: &'a DmId,
    other: &'a Actor,
    write: Write,
}

impl WriteGate for ConsentGate<'_> {
    fn check(&self) -> BoxFuture<'_, Result<(), MessageError>> {
        Box::pin(async move {
            if !self.other.is_local_to(&self.dms.home) {
                return Ok(());
            }
            let verdict = self
                .dms
                .may_deliver(self.actor, self.dm_id, self.other)
                .await
                .map_err(gate_fault)?;
            match (verdict, self.write) {
                (Verdict::Refused, _) => Err(MessageError::Refused(Refusal::Refused)),
                (Verdict::Deliver(Consent::Accepted), _) | (_, Write::Edit) => Ok(()),
                (_, Write::React) => Err(MessageError::Refused(Refusal::Pending)),
            }
        })
    }
}

/// A fault of the gate's lookups, as the message layer answers one.
fn gate_fault(e: DmError) -> MessageError {
    match e {
        DmError::Db(e) => MessageError::Db(e),
        DmError::Message(e) => e,
        other => MessageError::Db(crate::db::DbError::Query(other.to_string())),
    }
}

/// A message layer's `404` as the conversation's.
fn in_conversation(e: MessageError) -> DmError {
    match e {
        MessageError::NotFound(_) => DmError::NotFound(NO_MESSAGE),
        e => DmError::Message(e),
    }
}

impl Dms {
    /// `PATCH …/dms/{raw}/messages/{message_id}` by `actor`, with `body`,
    /// the `MessageUpdate` as received: the edited message.
    pub async fn edit(
        &self,
        actor: &Actor,
        raw: &str,
        message_id: &str,
        body: Value,
    ) -> Result<StoredMessage, DmError> {
        let (dm_id, other) = self.conversation(actor, raw).await?;
        let _turn = self.locks.lock(dm_id.as_str()).await;
        let scope = Scope::dm(dm_id.clone());
        let gate = ConsentGate {
            dms: self,
            actor,
            dm_id: &dm_id,
            other: &other,
            write: Write::Edit,
        };
        self.messages
            .in_scope(&scope)
            .edit_gated(actor, message_id, body, None, &gate)
            .await
            .map_err(in_conversation)
    }

    /// `DELETE …/dms/{raw}/messages/{message_id}` by `actor`: `204`
    /// whether it was deleted now or before, a repeat emitting nothing.
    pub async fn delete(&self, actor: &Actor, raw: &str, message_id: &str) -> Result<(), DmError> {
        let (dm_id, _) = self.conversation(actor, raw).await?;
        let scope = Scope::dm(dm_id);
        let log = self.messages.in_scope(&scope);
        let message = log.message(message_id).await.map_err(in_conversation)?;
        if message.author != *actor {
            return Err(DmError::Forbidden(NOT_AUTHOR));
        }
        match log.delete(actor, message_id, false, None).await {
            Ok(Deleted::Now | Deleted::Already(_)) => Ok(()),
            Err(e) => Err(in_conversation(e)),
        }
    }

    /// `PUT …/dms/{raw}/messages/{message_id}/reactions/{key}` by
    /// `actor`, with `put` the body as read: the reaction, new or held.
    pub async fn add_reaction(
        &self,
        actor: &Actor,
        raw: &str,
        message_id: &str,
        key: &str,
        put: Result<&ReactionPut, Invalid>,
    ) -> Result<Added, DmError> {
        let (dm_id, other) = self.conversation(actor, raw).await?;
        let _turn = self.locks.lock(dm_id.as_str()).await;
        let scope = Scope::dm(dm_id.clone());
        let gate = ConsentGate {
            dms: self,
            actor,
            dm_id: &dm_id,
            other: &other,
            write: Write::React,
        };
        self.messages
            .in_scope(&scope)
            .add_reaction_gated(actor, message_id, key, put, None, &gate)
            .await
            .map_err(in_conversation)
    }

    /// `DELETE …/dms/{raw}/messages/{message_id}/reactions/{key}` by
    /// `actor`: `204` whether or not they held it, emitting `dm.reaction`
    /// only when they did.
    pub async fn remove_reaction(
        &self,
        actor: &Actor,
        raw: &str,
        message_id: &str,
        key: &str,
    ) -> Result<(), DmError> {
        let (dm_id, _) = self.conversation(actor, raw).await?;
        let scope = Scope::dm(dm_id);
        self.messages
            .in_scope(&scope)
            .remove_reaction(actor, message_id, key, None)
            .await
            .map_err(in_conversation)?;
        Ok(())
    }
}
