//! A user's DM preferences (docs/decisions/0028, *DM consent*): who may DM
//! them directly, and what happens to everyone else. This provider's
//! extension until the spec adopts consent; the DM gate reads them through
//! [`super::DmPreferencesSource`].

use serde::{Deserialize, Serialize};

/// The tier whose members may DM the user directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DmAllow {
    /// Any authenticated user, local or remote.
    Authenticated,
    /// Someone who shares a group hosted here with the user, or a contact.
    SharedGroups,
    /// Accepted contacts only (§6.7).
    Contacts,
    /// No one.
    Nobody,
}

impl DmAllow {
    /// Every value, in the order above.
    pub const ALL: [Self; 4] = [
        Self::Authenticated,
        Self::SharedGroups,
        Self::Contacts,
        Self::Nobody,
    ];

    /// The wire and stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authenticated => "authenticated",
            Self::SharedGroups => "sharedGroups",
            Self::Contacts => "contacts",
            Self::Nobody => "nobody",
        }
    }

    /// The value spelled `s`, if any.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// What happens to a DM from a sender outside [`DmAllow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DmOthers {
    /// Delivered, marked as a message request.
    Requests,
    /// Refused with `403` `dm_refused`.
    Refuse,
}

impl DmOthers {
    /// Every value, in the order above.
    pub const ALL: [Self; 2] = [Self::Requests, Self::Refuse];

    /// The wire and stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::Refuse => "refuse",
        }
    }

    /// The value spelled `s`, if any.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// A user's DM preferences, as `GET|PUT /api/me/dm-settings` carry them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmPreferences {
    /// Who may DM the user directly.
    pub allow: DmAllow,
    /// What happens to everyone else.
    pub others: DmOthers,
}

impl Default for DmPreferences {
    /// `sharedGroups` and `requests`: a well-formed DM is never refused by
    /// default, so a client that knows nothing of this extension
    /// interoperates; a stranger's first message arrives as a request.
    fn default() -> Self {
        Self {
            allow: DmAllow::SharedGroups,
            others: DmOthers::Requests,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_round_trip_and_match_serde() {
        for v in DmAllow::ALL {
            assert_eq!(DmAllow::parse(v.as_str()), Some(v));
            assert_eq!(serde_json::to_value(v).unwrap(), v.as_str());
        }
        for v in DmOthers::ALL {
            assert_eq!(DmOthers::parse(v.as_str()), Some(v));
            assert_eq!(serde_json::to_value(v).unwrap(), v.as_str());
        }
        assert_eq!(DmAllow::parse("SharedGroups"), None);
        assert_eq!(DmOthers::parse(""), None);
    }

    #[test]
    fn the_defaults_never_refuse() {
        let d = DmPreferences::default();
        assert_eq!(
            serde_json::to_value(d).unwrap(),
            serde_json::json!({"allow": "sharedGroups", "others": "requests"})
        );
    }
}
