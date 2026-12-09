//! A local user's conversation list (§7.4 *Conversation pointers*,
//! *Listing & reading*; §6.9 *Accepting and declining*):
//! `PUT /api/me/dms/{dmId}`, `POST /api/me/dms/{dmId}/accept` and
//! `…/decline`, and `GET /api/me/dms`.

use ofscp_core::wire::{ConversationPointer, DmConversation, Paged};
use ofscp_core::{Actor, DmId};
use serde_json::Value;

use super::store::{Consent, Entry, Written};
use super::{DmError, Dms, NO_CONVERSATION, WRITE_ATTEMPTS};
use crate::db::DbError;
use crate::federation::Decision;
use crate::groups::paging::{self, PageQuery, SortKey};

/// The `400` of a pointer whose `dmId` is not the caller's with `with`.
const NOT_DERIVED: &str = "the dmId is not the conversation of the caller and `with`";

impl Dms {
    /// `PUT /api/me/dms/{raw}` by local `caller` (§7.4 *Conversation
    /// pointers*): every `400` first, then the federation policy on the
    /// counterparty's provider, then the pointer is recorded, the
    /// conversation made `accepted` (§6.9: writing to someone is consent)
    /// and `dm.conversation` sent to all the caller's connections.
    pub async fn put_pointer(
        &self,
        caller: &Actor,
        raw: &str,
        body: Value,
    ) -> Result<DmConversation, DmError> {
        let dm_id = DmId::parse(raw).map_err(|_| DmError::Invalid(NOT_DERIVED.to_owned()))?;
        let pointer: ConversationPointer = serde_json::from_value(body)
            .map_err(|e| DmError::Invalid(format!("the body does not match the schema: {e}")))?;
        let with = pointer.with;
        if with == *caller {
            return Err(DmError::Invalid("`with` must not be the caller".to_owned()));
        }
        if DmId::derive(caller, &with) != dm_id {
            return Err(DmError::Invalid(NOT_DERIVED.to_owned()));
        }
        if let Some(m) = &pointer.last_message
            && m.author != *caller
        {
            return Err(DmError::Invalid(
                "lastMessage must be authored by the caller".to_owned(),
            ));
        }
        if !with.is_local_to(&self.home) {
            // Guest accounts are never federated (§4.8; decision 0030
            // *Guests*).
            if self.accounts.is_local_guest(caller, &self.home).await? {
                return Err(DmError::Forbidden("guest accounts are not federated"));
            }
            match self.policy.decide(with.domain()) {
                Decision::Permitted => {}
                Decision::Denied => return Err(DmError::Denied(with.domain().clone())),
                Decision::Unknown => return Err(DmError::PolicyUnknown),
            }
        }
        let _turn = self.locks.lock(dm_id.as_str()).await;
        let at = self.now_micros();
        let sent = pointer.last_message;
        let (_, after) = self
            .update_entry(caller, &dm_id, &with, Consent::Accepted, |e| {
                e.pointer = true;
                if let Some(m) = &sent {
                    e.sent = Some((m.clone(), at));
                }
                e.consent = Consent::Accepted;
                e.updated_at = e.updated_at.max(at);
            })
            .await?;
        self.announce(&after).await;
        self.view(&after).await
    }

    /// `POST /api/me/dms/{raw}/accept` or `…/decline` by local `caller`
    /// (§6.9): `404` for a conversation not in the caller's list; the
    /// state set, `dm.conversation` sent when it changed.
    pub async fn set_consent(
        &self,
        caller: &Actor,
        raw: &str,
        consent: Consent,
    ) -> Result<DmConversation, DmError> {
        let dm_id = DmId::parse(raw).map_err(|_| DmError::NotFound(NO_CONVERSATION))?;
        let _turn = self.locks.lock(dm_id.as_str()).await;
        for _ in 0..WRITE_ATTEMPTS {
            let listed = |e: &Entry| e.listed() && e.derives();
            let Some(mut entry) = self.store.entry(caller, &dm_id).await?.filter(listed) else {
                return Err(DmError::NotFound(NO_CONVERSATION));
            };
            if entry.consent == consent {
                return self.view(&entry).await;
            }
            entry.set_consent(consent, self.now_micros());
            if let Written::Done(after) = self.store.write(&entry).await? {
                self.announce(&after).await;
                return self.view(&after).await;
            }
        }
        Err(DmError::Db(DbError::Contended(format!(
            "dm entry of {caller} for {dm_id}: no write after {WRITE_ATTEMPTS} attempts"
        ))))
    }

    /// `GET /api/me/dms` for local `owner` (§7.4 *Listing & reading*): the
    /// conversations of their list, newest activity first, paged as §7.2.
    /// An entry whose counterparty does not derive its `dmId` is left out
    /// (§7.4 *Conversation pointers*).
    pub async fn list(
        &self,
        owner: &Actor,
        query: &PageQuery,
    ) -> Result<Paged<DmConversation>, DmError> {
        let mut items = Vec::new();
        for entry in self.store.entries(owner).await? {
            if !(entry.listed() && entry.derives()) {
                continue;
            }
            let entry = self.settle_contact(entry).await?;
            let key = SortKey {
                at: entry.updated_at,
                id: entry.dm_id.to_string(),
            };
            items.push((key, self.view(&entry).await?));
        }
        paging::page(&format!("dms {owner}"), items, query).map_err(|e| DmError::Invalid(e.0))
    }
}
