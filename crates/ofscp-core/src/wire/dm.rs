//! Private conversations between two people (spec §7.4, §8.3).

use serde::{Deserialize, Serialize};

use crate::{Actor, DmId};

use super::{
    Attachment, Content, DmConsent, Message, MessageReference, MetadataObject, Paged, Timestamp,
    some,
};

/// A private conversation, as `GET /api/me/dms` lists it (§7.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmConversation {
    /// Its id, derived from the two participants.
    pub id: DmId,
    /// The two people in it.
    pub participants: [Actor; 2],
    /// The newest message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message: Option<Message>,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// Its consent state for its owner (§6.9), served only by a provider
    /// that supports DM consent. Read it through
    /// [`DmConversation::consent_or_default`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<DmConsent>,
    /// Extension data.
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}

impl DmConversation {
    /// The consent state, with a missing one read as `accepted`, as §6.9
    /// tells a client to.
    pub fn consent_or_default(&self) -> DmConsent {
        self.consent.clone().unwrap_or(DmConsent::Accepted)
    }
}

/// `GET /api/me/dms`: one page of your conversations (§7.4).
pub type DmConversationsResponse = Paged<DmConversation>;

/// A private message, sent to the *recipient's* provider:
/// `POST /api/federation/dms/{dmId}/messages` (§7.4, §8.3).
///
/// Decoding one does not check the type of its `reference`, which is an
/// open enum: the recipient's provider must itself refuse any but `reply`
/// with `400`. It does so for a new message only, after the duplicate
/// lookup, as a retry gets the existing message whatever it references
/// (§7.4, lost-conn/ofscp#48).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmMessageCreate {
    /// The client's own id for it.
    pub client_message_id: String,
    /// The recipient. Clients should name them (§7.4).
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub to: Option<Actor>,
    /// What it says.
    pub content: Content,
    /// Files attached.
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub attachments: Option<Vec<Attachment>>,
    /// Who it mentions; authoritative for notifications when present
    /// (§5.3, §10.1).
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub mentions: Option<Vec<Actor>>,
    /// The message it replies to.
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub reference: Option<MessageReference>,
}

/// `PUT /api/me/dms/{dmId}`: a pointer at home to a conversation whose
/// messages live on the other person's provider (§7.4, "Conversation
/// pointers").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationPointer {
    /// The other person.
    pub with: Actor,
    /// The message just sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_message: Option<Message>,
}
