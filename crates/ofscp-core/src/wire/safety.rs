//! Blocks (§6.8) and DM consent (§6.9): the actors a user blocks, who may
//! DM them, and the consent state of each conversation.
//!
//! As in [`super::privacy`], each enumeration a client sends comes in a
//! closed form ([`DmAllow`], [`DmOthers`]), so a provider refuses an
//! unknown value while decoding, and an open form for what a provider
//! answers ([`DmAllowPolicy`], [`DmOthersPolicy`], [`DmConsent`]).

use serde::{Deserialize, Serialize};

use super::{MetadataObject, Timestamp, open_enum, some};
use crate::Actor;

/// An actor the authenticated user blocks (§6.8). Blocks are private to the
/// blocking user and never federated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    /// The blocked actor, in canonical form (§2.2).
    pub user: Actor,
    /// When the block was made.
    pub created_at: Timestamp,
    /// Extension data (§5.4).
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}

/// `GET /api/me/blocks` (§6.8): every actor the user blocks, newest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlocksResponse {
    /// The blocks.
    pub blocks: Vec<Block>,
    /// Extension data (§5.4).
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}

open_enum! {
    /// Who may DM a user directly, as a provider reports it (§6.9). An
    /// actor the user's contact entry holds as `accepted` is inside every
    /// value except `nobody`.
    pub enum DmAllowPolicy {
        /// Any authenticated user, on any provider.
        Authenticated = "authenticated",
        /// Senders who share at least one group with the user.
        SharedGroups = "sharedGroups",
        /// The user's accepted contacts (§6.7).
        Contacts = "contacts",
        /// No one.
        Nobody = "nobody",
    }
}

/// Who may DM a user directly, as the user sets it (§6.9). `public` is not
/// a value: a DM always has an authenticated sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DmAllow {
    /// Any authenticated user, on any provider.
    Authenticated,
    /// Senders who share at least one group with the user.
    SharedGroups,
    /// The user's accepted contacts (§6.7).
    Contacts,
    /// No one.
    Nobody,
}

impl DmAllow {
    /// Every value, in the spec's order.
    pub const ALL: [Self; 4] = [
        Self::Authenticated,
        Self::SharedGroups,
        Self::Contacts,
        Self::Nobody,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authenticated => "authenticated",
            Self::SharedGroups => "sharedGroups",
            Self::Contacts => "contacts",
            Self::Nobody => "nobody",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

impl From<DmAllow> for DmAllowPolicy {
    fn from(v: DmAllow) -> Self {
        Self::from(v.as_str())
    }
}

open_enum! {
    /// What happens to a DM from a sender outside `allow`, as a provider
    /// reports it (§6.9).
    pub enum DmOthersPolicy {
        /// Delivered as a message request.
        Requests = "requests",
        /// Refused with `dm_refused`.
        Refuse = "refuse",
    }
}

/// What happens to a DM from a sender outside `allow`, as the user sets it
/// (§6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DmOthers {
    /// Delivered as a message request.
    Requests,
    /// Refused with `dm_refused`.
    Refuse,
}

impl DmOthers {
    /// Every value, in the spec's order.
    pub const ALL: [Self; 2] = [Self::Requests, Self::Refuse];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::Refuse => "refuse",
        }
    }

    /// Parse the wire spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

impl From<DmOthers> for DmOthersPolicy {
    fn from(v: DmOthers) -> Self {
        Self::from(v.as_str())
    }
}

open_enum! {
    /// The consent state of a conversation in its owner's conversation list
    /// (§6.9). A client treats a missing state as `accepted`.
    pub enum DmConsent {
        /// An ordinary conversation.
        Accepted = "accepted",
        /// A message request, waiting for the owner's accept or decline.
        Request = "request",
        /// A request the owner declined.
        Declined = "declined",
    }
}

/// DM settings (§6.9): `GET /api/me/dm-settings` and the answer to
/// `PUT /api/me/dm-settings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmSettings {
    /// Who may DM the user directly.
    pub allow: DmAllowPolicy,
    /// What happens to a DM from anyone else.
    pub others: DmOthersPolicy,
    /// Extension data (§5.4).
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}

/// `PUT /api/me/dm-settings` (§6.9): a full replace, so `allow` and
/// `others` are both required.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmSettingsUpdate {
    /// Who may DM the user directly.
    pub allow: DmAllow,
    /// What happens to a DM from anyone else.
    pub others: DmOthers,
    /// Extension data. The update replaces the stored list, so absent and
    /// `[]` both clear it; they are kept apart only so that each re-encodes
    /// as it came. `null` is refused. Read it through
    /// [`DmSettingsUpdate::new_metadata`].
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<Vec<MetadataObject>>,
}

impl DmSettingsUpdate {
    /// The metadata list to store: empty when `metadata` is absent, since
    /// absent clears it.
    pub fn new_metadata(&self) -> &[MetadataObject] {
        self.metadata.as_deref().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn closed_and_open_forms_agree_on_spellings() {
        for v in DmAllow::ALL {
            assert_eq!(serde_json::to_value(v).unwrap(), json!(v.as_str()));
            assert_eq!(DmAllow::parse(v.as_str()), Some(v));
            assert!(DmAllowPolicy::from(v).is_known());
        }
        for v in DmOthers::ALL {
            assert_eq!(serde_json::to_value(v).unwrap(), json!(v.as_str()));
            assert_eq!(DmOthers::parse(v.as_str()), Some(v));
            assert!(DmOthersPolicy::from(v).is_known());
        }
        assert_eq!(DmAllow::parse("public"), None);
        assert_eq!(DmAllow::parse("shared_groups"), None);
    }

    #[test]
    fn answers_keep_values_this_version_does_not_know() {
        let s: DmSettings =
            serde_json::from_value(json!({"allow": "friendsOfFriends", "others": "hold"})).unwrap();
        assert_eq!(s.allow, DmAllowPolicy::Other("friendsOfFriends".into()));
        assert_eq!(s.others, DmOthersPolicy::Other("hold".into()));
        assert!(s.metadata.is_empty());
    }

    #[test]
    fn an_update_refuses_null_and_keeps_its_metadata_form() {
        for body in [
            json!({"allow": "contacts", "others": "refuse"}),
            json!({"allow": "contacts", "others": "refuse", "metadata": []}),
        ] {
            let u: DmSettingsUpdate = serde_json::from_value(body.clone()).unwrap();
            assert!(u.new_metadata().is_empty());
            assert_eq!(serde_json::to_value(&u).unwrap(), body);
        }
        for bad in [
            json!({"allow": "contacts", "others": "refuse", "metadata": null}),
            json!({"allow": null, "others": "refuse"}),
            json!({"allow": "contacts", "others": "hold"}),
        ] {
            assert!(serde_json::from_value::<DmSettingsUpdate>(bad).is_err());
        }
    }
}
