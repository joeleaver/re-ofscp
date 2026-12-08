//! The known-providers list (spec §8.6; docs/decisions/0030) as the admin
//! API (`/api/admin/known-providers*`) shows and changes it. The public
//! `GET /api/providers` uses the protocol's own
//! [`ProvidersResponse`](crate::wire::ProvidersResponse). Like the rest of
//! this provider's admin JSON, the payloads are camelCase.

use serde::{Deserialize, Serialize};

/// Most entries on the list, federated and manual together.
pub const MAX_KNOWN_PROVIDERS: usize = 1000;

/// Longest name an admin may give a peer, in bytes.
pub const MAX_PEER_NAME_LEN: usize = 100;

/// Longest note an admin may leave on a peer, in bytes.
pub const MAX_PEER_NOTE_LEN: usize = 200;

/// How a peer came to be on the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerSource {
    /// A remote actor's signature from it verified here. The entry seen
    /// longest ago is evicted when the list is full.
    Federated,
    /// An admin added it (or pinned a federated entry). Never evicted.
    Manual,
}

impl PeerSource {
    /// The stored and wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Federated => "federated",
            Self::Manual => "manual",
        }
    }

    /// Parse the stored spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "federated" => Some(Self::Federated),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// One known provider, as the admin API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KnownProviderView {
    /// Its canonical authority.
    pub domain: String,
    /// How it came to be on the list.
    pub source: PeerSource,
    /// The name an admin gave it, possibly empty.
    pub name: String,
    /// The note an admin left, possibly empty.
    pub note: String,
    /// The admin who added or pinned it; empty for a federated entry.
    pub added_by: String,
    /// RFC 3339.
    pub added_at: String,
    /// When a signature from it last verified here, or when it was added
    /// (RFC 3339).
    pub last_seen_at: String,
    /// Whether the federation policy now denies it. A denied peer is never
    /// shared nor fetched from, but stays on the list so that lifting the
    /// denial restores it.
    pub denied: bool,
}

/// `GET /api/admin/known-providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KnownProvidersView {
    /// Whether `GET /api/providers` shares the list
    /// (`SHARE_KNOWN_PROVIDERS`); `403` there when not.
    pub shared: bool,
    /// The most entries the list holds.
    pub capacity: usize,
    /// The entries, by domain.
    pub providers: Vec<KnownProviderView>,
}

/// `POST /api/admin/known-providers` (operator): add a peer, or pin a
/// federated one so that it is never evicted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AddKnownProvider {
    /// The peer's authority (`host[:port]`); converted to canonical form.
    pub domain: String,
    /// An optional name (at most [`MAX_PEER_NAME_LEN`] bytes), shared as
    /// the entry's `name`.
    #[serde(default)]
    pub name: Option<String>,
    /// An optional note for admins (at most [`MAX_PEER_NOTE_LEN`] bytes).
    #[serde(default)]
    pub note: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_round_trip() {
        for s in [PeerSource::Federated, PeerSource::Manual] {
            assert_eq!(PeerSource::parse(s.as_str()), Some(s));
            assert_eq!(
                serde_json::to_value(s).unwrap(),
                serde_json::Value::String(s.as_str().to_owned())
            );
        }
        assert_eq!(PeerSource::parse("scraped"), None);
    }

    #[test]
    fn add_refuses_unknown_fields() {
        let ok: AddKnownProvider = serde_json::from_str(r#"{"domain":"b.example"}"#).unwrap();
        assert_eq!(ok.name, None);
        assert!(serde_json::from_str::<AddKnownProvider>(r#"{"domain":"b","x":1}"#).is_err());
    }
}
