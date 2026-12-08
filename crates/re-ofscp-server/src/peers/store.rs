//! The stored known-providers list (`KnownProvider` in `schema.rhype`;
//! docs/decisions/0034). Every query is built with [`Ql`].

use std::sync::Arc;

use re_ofscp_types::Authority;
use re_ofscp_types::peers::{MAX_KNOWN_PROVIDERS, PeerSource};
use serde::Deserialize;

use crate::db::{Db, DbError, Ql};
use crate::timefmt::unix;

/// One entry of the list, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPeer {
    /// Its canonical authority.
    pub domain: Authority,
    /// How it came to be on the list.
    pub source: PeerSource,
    /// The name an admin gave it; empty for none.
    pub name: String,
    /// The note an admin left; empty for none.
    pub note: String,
    /// The admin who added or pinned it; empty for a federated entry.
    pub added_by: String,
    /// Unix seconds.
    pub added_at: i64,
    /// Unix seconds.
    pub last_seen_at: i64,
}

#[derive(Deserialize)]
struct PeerRow {
    domain: String,
    source: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    added_by: String,
    added_at: String,
    last_seen_at: String,
}

impl PeerRow {
    fn decode(self) -> Result<StoredPeer, DbError> {
        let bad =
            |what: &str| DbError::Decode(format!("KnownProvider {}: bad {what}", self.domain));
        Ok(StoredPeer {
            source: PeerSource::parse(&self.source).ok_or_else(|| bad("source"))?,
            added_at: unix(&self.added_at).ok_or_else(|| bad("added_at"))?,
            last_seen_at: unix(&self.last_seen_at).ok_or_else(|| bad("last_seen_at"))?,
            domain: Authority::parse_canonical(&self.domain).map_err(|_| bad("domain"))?,
            name: self.name,
            note: self.note,
            added_by: self.added_by,
        })
    }
}

/// Reads and writes `KnownProvider` rows. Callers serialize writes.
#[derive(Debug, Clone)]
pub struct PeerStore {
    db: Arc<Db>,
}

impl PeerStore {
    /// A store over `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// Every entry, by domain. The list is bounded, so one more row than
    /// the bound means the table holds rows this code never wrote: those
    /// past the bound are left out rather than read without limit.
    pub async fn all(&self) -> Result<Vec<StoredPeer>, DbError> {
        let q = Ql::new("KnownProvider.limit(")
            .uint(MAX_KNOWN_PROVIDERS as u64 + 1)
            .raw(")");
        let mut peers = self
            .db
            .fetch::<PeerRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.decode())
            .collect::<Result<Vec<_>, _>>()?;
        if peers.len() > MAX_KNOWN_PROVIDERS {
            tracing::warn!(
                "KnownProvider holds more rows than the list's bound; reading the first {MAX_KNOWN_PROVIDERS}"
            );
            peers.truncate(MAX_KNOWN_PROVIDERS);
        }
        peers.sort_by(|a, b| a.domain.as_str().cmp(b.domain.as_str()));
        Ok(peers)
    }

    /// The entry for `domain`, if any.
    pub async fn get(&self, domain: &Authority) -> Result<Option<StoredPeer>, DbError> {
        let q = Ql::new("KnownProvider.filter(.domain == ")
            .str(domain.as_str())
            .raw(")");
        match self.db.fetch::<PeerRow>(&q).await?.into_iter().next() {
            Some(row) => row.data.decode().map(Some),
            None => Ok(None),
        }
    }

    /// Store `peer` as a new entry. `Conflict` if `domain` is already on
    /// the list (`@unique`).
    pub async fn create(&self, peer: &StoredPeer) -> Result<StoredPeer, DbError> {
        let q = Ql::new("KnownProvider.create({ domain: ")
            .str(peer.domain.as_str())
            .raw(", source: ")
            .str(peer.source.as_str())
            .raw(", name: ")
            .str(&peer.name)
            .raw(", note: ")
            .str(&peer.note)
            .raw(", added_by: ")
            .str(&peer.added_by)
            .raw(", added_at: ")
            .unix_seconds(peer.added_at)
            .raw(", last_seen_at: ")
            .unix_seconds(peer.last_seen_at)
            .raw(" })");
        self.db.write_one::<PeerRow>(&q).await?.data.decode()
    }

    /// Mark `domain` seen at `now`. No effect if it is not on the list.
    pub async fn touch(&self, domain: &Authority, now: i64) -> Result<(), DbError> {
        let q = Ql::new("KnownProvider.filter(.domain == ")
            .str(domain.as_str())
            .raw(").update({ last_seen_at: ")
            .unix_seconds(now)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Make `peer`'s entry manual, with its name, note and admin: pinning
    /// a federated entry. `None` if it is no longer on the list.
    pub async fn pin(&self, peer: &StoredPeer) -> Result<Option<StoredPeer>, DbError> {
        let q = Ql::new("KnownProvider.filter(.domain == ")
            .str(peer.domain.as_str())
            .raw(").update({ source: ")
            .str(PeerSource::Manual.as_str())
            .raw(", name: ")
            .str(&peer.name)
            .raw(", note: ")
            .str(&peer.note)
            .raw(", added_by: ")
            .str(&peer.added_by)
            .raw(" })");
        let rows = self.db.write_one_object_as::<PeerRow>(&q).await?;
        match rows.into_iter().next() {
            Some(row) => row.data.decode().map(Some),
            None => Ok(None),
        }
    }

    /// Remove `domain`'s entry. Removing an absent one is not an error.
    pub async fn remove(&self, domain: &Authority) -> Result<(), DbError> {
        let q = Ql::new("KnownProvider.filter(.domain == ")
            .str(domain.as_str())
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}
