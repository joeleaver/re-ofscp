//! The rows of direct conversations (docs/decisions/0036): `DmPair`, the
//! two participants a derivation found for a `dmId`, and `DmEntry`, one
//! conversation of a local user's list with its consent state (§7.4,
//! §6.9). Every write of an entry is a compare-and-set on its `rev`.

use std::sync::Arc;

use ofscp_core::wire::{DmConsent, Message};
use ofscp_core::{Actor, DmId, LocalId};
use serde::Deserialize;

use crate::db::doc::new_id;
use crate::db::{Db, DbError, Ql, key_range};

/// Entries read per query when listing an owner's conversations.
const ENTRY_SCAN_PAGE: usize = 500;

/// A conversation's consent state for its owner (§6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consent {
    /// The owner takes the conversation's DMs.
    Accepted,
    /// The other participant's DMs arrive as message requests.
    Request,
    /// The owner refuses the other participant's DMs.
    Declined,
}

impl Consent {
    /// The stored and wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Consent::Accepted => "accepted",
            Consent::Request => "request",
            Consent::Declined => "declined",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "accepted" => Some(Consent::Accepted),
            "request" => Some(Consent::Request),
            "declined" => Some(Consent::Declined),
            _ => None,
        }
    }

    /// The wire value.
    pub fn to_wire(self) -> DmConsent {
        match self {
            Consent::Accepted => DmConsent::Accepted,
            Consent::Request => DmConsent::Request,
            Consent::Declined => DmConsent::Declined,
        }
    }

    /// Of two states one user holds for one conversation after a guest
    /// merge, the one that stays (§6.9 *Guest accounts*): `declined` over
    /// both others, `accepted` over `request`.
    pub fn stronger(self, other: Consent) -> Consent {
        match (self, other) {
            (Consent::Declined, _) | (_, Consent::Declined) => Consent::Declined,
            (Consent::Accepted, _) | (_, Consent::Accepted) => Consent::Accepted,
            _ => Consent::Request,
        }
    }
}

/// One conversation of a local user's list.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The local user whose list it is.
    pub owner: Actor,
    /// The conversation.
    pub dm_id: DmId,
    /// The other participant.
    pub peer: Actor,
    /// The last message the owner received, and when this provider stored
    /// it (unix microseconds).
    pub received: Option<(LocalId, i64)>,
    /// The log position (`seq`) of that message, so a late record of an
    /// older one never moves the entry back; `0` when unknown (none
    /// received, or an entry written before it was kept).
    pub received_seq: i64,
    /// The pointer's cached `lastMessage` (§7.4), and when it was stored.
    pub sent: Option<(Message, i64)>,
    /// Whether the owner recorded a conversation pointer (or sent a DM
    /// through this provider).
    pub pointer: bool,
    /// The consent state.
    pub consent: Consent,
    /// When the consent state was last set (unix microseconds; `0` for an
    /// entry not yet written): by the delivery that created the entry, an
    /// accept or decline, a pointer, a DM sent, or becoming contacts. A
    /// contact accepted after a decline overrides it, and any accepted
    /// contact a stored `request` (`Dms::settle_contact`).
    pub consent_at: i64,
    /// The conversation's last activity (unix microseconds).
    pub updated_at: i64,
    /// The compare-and-set version, `""` for an entry not yet written.
    pub rev: String,
}

impl Entry {
    /// A new, empty entry of `owner`'s for `dm_id` with `peer`.
    pub fn new(owner: Actor, dm_id: DmId, peer: Actor, consent: Consent) -> Self {
        Self {
            owner,
            dm_id,
            peer,
            received: None,
            received_seq: 0,
            sent: None,
            pointer: false,
            consent,
            consent_at: 0,
            updated_at: 0,
            rev: String::new(),
        }
    }

    /// Set the consent state to `consent` at `at` (unix microseconds),
    /// recording when only if it changes.
    pub fn set_consent(&mut self, consent: Consent, at: i64) {
        if self.consent != consent {
            self.consent = consent;
            self.consent_at = at;
        }
    }

    /// Whether the entry belongs to the list (§7.4): a message received,
    /// or a pointer.
    pub fn listed(&self) -> bool {
        self.received.is_some() || self.pointer
    }

    /// Whether its counterparty derives its `dmId` with its owner (§7.4
    /// *Conversation pointers*: one that does not is ignored).
    pub fn derives(&self) -> bool {
        self.peer != self.owner && DmId::derive(&self.owner, &self.peer) == self.dm_id
    }
}

/// The `@unique` key of `owner`'s entry for `dm_id`.
pub fn entry_key(owner: &Actor, dm_id: &DmId) -> String {
    format!("{owner} {dm_id}")
}

#[derive(Deserialize)]
struct PairRow {
    a: String,
    b: String,
}

#[derive(Deserialize)]
struct EntryRow {
    key: String,
    owner: String,
    dm_id: String,
    peer: String,
    #[serde(default)]
    received_id: String,
    #[serde(default)]
    received_at: i64,
    #[serde(default)]
    received_seq: i64,
    #[serde(default)]
    sent_doc: String,
    #[serde(default)]
    sent_at: i64,
    #[serde(default)]
    pointer: i64,
    consent: String,
    #[serde(default)]
    consent_at: i64,
    #[serde(default)]
    updated_at: i64,
    rev: String,
}

impl EntryRow {
    fn decode(self) -> Result<Entry, DbError> {
        let bad = |what: &str| DbError::Decode(format!("dm entry {}: bad {what}", self.key));
        let actor = |s: &str, what| Actor::parse_canonical(s).map_err(|_| bad(what));
        let received = if self.received_id.is_empty() {
            None
        } else {
            let id = LocalId::new(&self.received_id).map_err(|_| bad("received_id"))?;
            Some((id, self.received_at))
        };
        // A cached preview that cannot be read is no preview: it is a
        // cache, and the listing does without it.
        let sent = if self.sent_doc.is_empty() {
            None
        } else {
            match serde_json::from_str::<Message>(&self.sent_doc) {
                Ok(m) => Some((m, self.sent_at)),
                Err(e) => {
                    tracing::warn!(key = %self.key, error = %e, "unreadable cached DM preview");
                    None
                }
            }
        };
        Ok(Entry {
            owner: actor(&self.owner, "owner")?,
            dm_id: DmId::parse(&self.dm_id).map_err(|_| bad("dm_id"))?,
            peer: actor(&self.peer, "peer")?,
            received,
            received_seq: self.received_seq,
            sent,
            pointer: self.pointer != 0,
            consent: Consent::parse(&self.consent).ok_or_else(|| bad("consent"))?,
            consent_at: self.consent_at,
            updated_at: self.updated_at,
            rev: self.rev.clone(),
        })
    }
}

/// How a compare-and-set write of an entry went.
#[derive(Debug, Clone, PartialEq)]
pub enum Written {
    /// Written; the entry as it now stands.
    Done(Box<Entry>),
    /// Another writer changed (or created) the entry first: read it again.
    Lost,
}

/// The DM rows.
#[derive(Debug, Clone)]
pub struct DmStore {
    db: Arc<Db>,
}

impl DmStore {
    /// Rows in `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// The participants recorded for `dm_id`, if any.
    pub async fn pair(&self, dm_id: &DmId) -> Result<Option<[Actor; 2]>, DbError> {
        let q = Ql::new("DmPair.filter(.dm_id == ")
            .str(dm_id.as_str())
            .raw(")");
        let Some(row) = self.db.fetch::<PairRow>(&q).await?.into_iter().next() else {
            return Ok(None);
        };
        let parse = |s: &str| {
            Actor::parse_canonical(s)
                .map_err(|_| DbError::Decode(format!("dm pair {dm_id}: bad actor")))
        };
        Ok(Some([parse(&row.data.a)?, parse(&row.data.b)?]))
    }

    /// Record that `a` and `b` are the participants of `dm_id`, unless a
    /// pair is recorded already (a concurrent derivation found the same).
    pub async fn put_pair(&self, dm_id: &DmId, a: &Actor, b: &Actor) -> Result<(), DbError> {
        let q = Ql::new("DmPair.create({ dm_id: ")
            .str(dm_id.as_str())
            .raw(", a: ")
            .actor(&a.to_string())
            .raw(", b: ")
            .actor(&b.to_string())
            .raw(" })");
        match self.db.write_one_object(&q).await {
            Ok(_) | Err(DbError::Conflict(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Every pair naming `actor`, as `(dmId, a, b)` text.
    pub async fn pairs_of(&self, actor: &Actor) -> Result<Vec<(String, String, String)>, DbError> {
        #[derive(Deserialize)]
        struct Row {
            dm_id: String,
            a: String,
            b: String,
        }
        let me = actor.to_string();
        let rows = key_range::read_all(
            ENTRY_SCAN_PAGE,
            |r: &Row| r.dm_id.as_str(),
            |after, through, limit| {
                let me = me.clone();
                async move {
                    let q = Ql::new("DmPair.filter((.a == ")
                        .str(&me)
                        .raw(" || .b == ")
                        .str(&me)
                        .raw(") && .dm_id > ")
                        .str(&after);
                    let q = match through {
                        Some(t) => q.raw(" && .dm_id <= ").str(&t),
                        None => q,
                    };
                    let q = q.raw(").limit(").uint(limit).raw(")");
                    Ok(self
                        .db
                        .fetch::<Row>(&q)
                        .await?
                        .into_iter()
                        .map(|r| r.data)
                        .collect())
                }
            },
        )
        .await?;
        Ok(rows.into_iter().map(|r| (r.dm_id, r.a, r.b)).collect())
    }

    /// Up to `limit` pairs naming `actor`, as `(dmId, a, b)` text.
    pub async fn pairs_naming(
        &self,
        actor: &str,
        limit: u64,
    ) -> Result<Vec<(String, String, String)>, DbError> {
        #[derive(Deserialize)]
        struct Row {
            dm_id: String,
            a: String,
            b: String,
        }
        let q = Ql::new("DmPair.filter(.a == ")
            .str(actor)
            .raw(" || .b == ")
            .str(actor)
            .raw(").limit(")
            .uint(limit)
            .raw(")");
        Ok(self
            .db
            .fetch::<Row>(&q)
            .await?
            .into_iter()
            .map(|r| (r.data.dm_id, r.data.a, r.data.b))
            .collect())
    }

    /// Delete the pair of `dm_id`, if it still names `actor`.
    pub async fn delete_pair(&self, dm_id: &str, actor: &str) -> Result<(), DbError> {
        let q = Ql::new("DmPair.filter(.dm_id == ")
            .str(dm_id)
            .raw(" && (.a == ")
            .str(actor)
            .raw(" || .b == ")
            .str(actor)
            .raw(")).delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// `owner`'s entry for `dm_id`, if any.
    pub async fn entry(&self, owner: &Actor, dm_id: &DmId) -> Result<Option<Entry>, DbError> {
        self.entry_by_key(&entry_key(owner, dm_id)).await
    }

    /// The entry with `key`, if any.
    pub async fn entry_by_key(&self, key: &str) -> Result<Option<Entry>, DbError> {
        let q = Ql::new("DmEntry.filter(.key == ").str(key).raw(")");
        match self.db.fetch::<EntryRow>(&q).await?.into_iter().next() {
            Some(row) => row.data.decode().map(Some),
            None => Ok(None),
        }
    }

    /// Every entry `owner` holds, in no particular order.
    pub async fn entries(&self, owner: &Actor) -> Result<Vec<Entry>, DbError> {
        let me = owner.to_string();
        let rows = key_range::read_all(
            ENTRY_SCAN_PAGE,
            |r: &EntryRow| r.key.as_str(),
            |after, through, limit| {
                let me = me.clone();
                async move {
                    let q = Ql::new("DmEntry.filter(.owner == ")
                        .str(&me)
                        .raw(" && .key > ")
                        .str(&after);
                    let q = match through {
                        Some(t) => q.raw(" && .key <= ").str(&t),
                        None => q,
                    };
                    let q = q.raw(").limit(").uint(limit).raw(")");
                    Ok(self
                        .db
                        .fetch::<EntryRow>(&q)
                        .await?
                        .into_iter()
                        .map(|r| r.data)
                        .collect())
                }
            },
        )
        .await?;
        rows.into_iter().map(EntryRow::decode).collect()
    }

    /// Up to `limit` entries naming `actor` as owner or peer: what a guest
    /// upgrade re-keys.
    pub async fn entries_naming(&self, actor: &str, limit: u64) -> Result<Vec<Entry>, DbError> {
        let q = Ql::new("DmEntry.filter(.owner == ")
            .str(actor)
            .raw(" || .peer == ")
            .str(actor)
            .raw(").limit(")
            .uint(limit)
            .raw(")");
        self.db
            .fetch::<EntryRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.decode())
            .collect()
    }

    /// Write `entry`: create it when its `rev` is empty, otherwise update
    /// the stored entry if it still has that `rev`.
    pub async fn write(&self, entry: &Entry) -> Result<Written, DbError> {
        let key = entry_key(&entry.owner, &entry.dm_id);
        let rev = new_id("rev_")?;
        let (sent_doc, sent_at) = match &entry.sent {
            Some((m, at)) => (crate::db::doc::json(m)?, *at),
            None => (String::new(), 0),
        };
        let (received_id, received_at) = match &entry.received {
            Some((id, at)) => (id.as_str(), *at),
            None => ("", 0),
        };
        let owner = entry.owner.to_string();
        let peer = entry.peer.to_string();
        let set = Ql::new("peer: ")
            .actor(&peer)
            .raw(", received_id: ")
            .str(received_id)
            .raw(", received_at: ")
            .int(received_at)
            .raw(", received_seq: ")
            .int(if entry.received.is_some() {
                entry.received_seq
            } else {
                0
            })
            .raw(", sent_doc: ")
            .str(&sent_doc)
            .raw(", sent_at: ")
            .int(sent_at)
            .raw(", pointer: ")
            .int(i64::from(entry.pointer))
            .raw(", consent: ")
            .str(entry.consent.as_str())
            .raw(", consent_at: ")
            .int(entry.consent_at)
            .raw(", updated_at: ")
            .int(entry.updated_at)
            .raw(", rev: ")
            .str(&rev);
        let q = if entry.rev.is_empty() {
            Ql::new("DmEntry.create({ key: ")
                .str(&key)
                .raw(", owner: ")
                .actor(&owner)
                .raw(", dm_id: ")
                .str(entry.dm_id.as_str())
                .raw(", ")
                .append(&set)
                .raw(" })")
        } else {
            // An update of the one entry the `@unique` key selects, so that
            // one storing a guest can be guarded (`Ql::update_one`).
            Ql::update_one(
                "DmEntry",
                Ql::new(".key == ")
                    .str(&key)
                    .raw(" && .rev == ")
                    .str(&entry.rev),
                set,
            )
        };
        match self.db.write_one_object_as::<EntryRow>(&q).await {
            // A filtered update that matched nothing (another write moved
            // the `rev` on) writes nothing and returns no row.
            Ok(rows) if !rows.is_empty() => Ok(Written::Done(Box::new(Entry {
                rev,
                ..entry.clone()
            }))),
            Ok(_) | Err(DbError::Conflict(_)) => Ok(Written::Lost),
            Err(e) => Err(e),
        }
    }

    /// Delete `entry` if it is still as read.
    pub async fn delete_entry(&self, entry: &Entry) -> Result<(), DbError> {
        let q = Ql::new("DmEntry.filter(.key == ")
            .str(&entry_key(&entry.owner, &entry.dm_id))
            .raw(" && .rev == ")
            .str(&entry.rev)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}
