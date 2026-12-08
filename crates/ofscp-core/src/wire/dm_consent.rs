//! DM consent and message requests (spec §6.9): a user's DM settings, and
//! the consent state of each of their conversations.
//!
//! As in [`super::privacy`], each settings enumeration comes in two forms:
//! an open one for what a provider answers ([`DmAllow`], [`DmOthers`]), and
//! a closed one for what a client may send ([`SetDmAllow`],
//! [`SetDmOthers`]), so a provider refuses an unknown value (such as
//! `"allow": "public"`) while decoding, as §6.9 requires (`400`).

use serde::{Deserialize, Serialize};

use super::{MetadataObject, open_enum, some};

open_enum! {
    /// Who may DM a user directly, as a provider reports it (§6.9). An
    /// actor the user's contact entry holds as `accepted` (§6.7) is inside
    /// every value except `nobody`.
    pub enum DmAllow {
        /// Any signed actor, on any provider.
        Authenticated = "authenticated",
        /// An actor who shares a group with the user, as the §6.1 tier
        /// defines it.
        SharedGroups = "sharedGroups",
        /// Only the user's accepted contacts (§6.7).
        Contacts = "contacts",
        /// No one.
        Nobody = "nobody",
    }
}

open_enum! {
    /// What happens to a DM from a sender outside [`DmAllow`], as a
    /// provider reports it (§6.9).
    pub enum DmOthers {
        /// Delivered as a message request.
        Requests = "requests",
        /// Refused `403` `dm_refused`.
        Refuse = "refuse",
    }
}

open_enum! {
    /// The consent state of a conversation for its owner (§6.9). A client
    /// treats a missing state as [`DmConsent::Accepted`]; see
    /// [`super::DmConversation::consent_or_default`].
    pub enum DmConsent {
        /// The owner takes DMs in it.
        Accepted = "accepted",
        /// A message request, kept apart until the owner accepts it.
        Request = "request",
        /// Declined: later DMs from the other participant are refused.
        Declined = "declined",
    }
}

/// The `allow` a user may set (§6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SetDmAllow {
    /// Any signed actor.
    Authenticated,
    /// An actor who shares a group with the user.
    SharedGroups,
    /// Only the user's accepted contacts.
    Contacts,
    /// No one.
    Nobody,
}

impl SetDmAllow {
    /// Every value, in the order above.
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

impl From<SetDmAllow> for DmAllow {
    fn from(v: SetDmAllow) -> Self {
        Self::from(v.as_str())
    }
}

/// The `others` a user may set (§6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SetDmOthers {
    /// Deliver as a message request.
    Requests,
    /// Refuse `dm_refused`.
    Refuse,
}

impl SetDmOthers {
    /// Every value, in the order above.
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

impl From<SetDmOthers> for DmOthers {
    fn from(v: SetDmOthers) -> Self {
        Self::from(v.as_str())
    }
}

/// DM settings (§6.9): `GET /api/me/dm-settings` and the answer to
/// `PUT /api/me/dm-settings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmSettings {
    /// Who may DM the user directly.
    pub allow: DmAllow,
    /// What happens to a DM from anyone else.
    pub others: DmOthers,
    /// Extension data.
    #[serde(default)]
    pub metadata: Vec<MetadataObject>,
}

/// `PUT /api/me/dm-settings` (§6.9): a full replace, so both `allow` and
/// `others` are required, and a value outside the spec's lists is refused
/// while decoding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmSettingsUpdate {
    /// Who may DM the user directly.
    pub allow: SetDmAllow,
    /// What happens to a DM from anyone else.
    pub others: SetDmOthers,
    /// Extension data. `null` is refused.
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub metadata: Option<Vec<MetadataObject>>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn closed_and_open_forms_agree_on_spellings() {
        for v in SetDmAllow::ALL {
            assert_eq!(serde_json::to_value(v).unwrap(), json!(v.as_str()));
            assert_eq!(SetDmAllow::parse(v.as_str()), Some(v));
            assert!(DmAllow::from(v).is_known());
        }
        for v in SetDmOthers::ALL {
            assert_eq!(serde_json::to_value(v).unwrap(), json!(v.as_str()));
            assert_eq!(SetDmOthers::parse(v.as_str()), Some(v));
            assert!(DmOthers::from(v).is_known());
        }
        assert_eq!(SetDmAllow::parse("shared_groups"), None);
        assert_eq!(SetDmOthers::parse(""), None);
    }

    #[test]
    fn answers_keep_values_this_version_does_not_know() {
        let s: DmSettings =
            serde_json::from_value(json!({"allow": "verified", "others": "hold"})).unwrap();
        assert_eq!(s.allow, DmAllow::Other("verified".into()));
        assert_eq!(s.others, DmOthers::Other("hold".into()));
        assert!(s.metadata.is_empty());
    }

    #[test]
    fn update_metadata_null_is_refused() {
        let body = json!({"allow": "contacts", "others": "refuse", "metadata": null});
        assert!(serde_json::from_value::<DmSettingsUpdate>(body).is_err());
    }
}
