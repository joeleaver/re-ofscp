//! The known-providers list (spec §3.5, §8.6; docs/decisions/0034).
//!
//! * **Learned from federation.** The verifier reports the home provider
//!   of every remote actor whose signature verifies here ([`PeerSink`]):
//!   such a provider published that actor's keys, so it is a working OFSCP
//!   provider we have federated with. Each provider is written at most once
//!   per [`NOTE_INTERVAL_SECS`] (a new entry, or its `last_seen_at`), in a
//!   task of its own, so the request that verified never waits on it.
//! * **Curated by operators** through the admin API: an added (or pinned)
//!   entry is `manual` and is never evicted.
//! * **Bounded** at [`MAX_KNOWN_PROVIDERS`]: a new federated peer evicts
//!   the federated entry seen longest ago; with only manual entries left,
//!   it is not recorded and an admin add is refused.
//! * **At most [`MAX_FEDERATED_PER_GROUP`] federated entries per
//!   registrable domain** ([`registrable_group`]): wildcard DNS makes
//!   signing domains free under one name, so a new one past the cap evicts
//!   its own group's entry seen longest ago, never another provider's.
//! * **Policy first** (§8 *Authorization*): a peer the federation policy
//!   denies is never recorded, never added, never shared and never fetched
//!   from. An entry whose peer is denied later stays stored (lifting the
//!   denial restores it) but is left out of everything but the admin view.
//! * Peers' own lists are **not** scraped (a MAY of §8.6): see decision
//!   0034 for why.

pub mod routes;
pub mod store;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use re_ofscp_types::Authority;
use re_ofscp_types::peers::{
    AddKnownProvider, MAX_KNOWN_PROVIDERS, MAX_PEER_NAME_LEN, MAX_PEER_NOTE_LEN, PeerSource,
};
use tokio::sync::Semaphore;

use self::store::{PeerStore, StoredPeer};
use crate::db::{Db, DbError};
use crate::federation::{Decision, FederationPolicy};
use crate::registrable::registrable_group;
use crate::signing::{Clock, PeerSink};

/// How often one provider's entry is written for its verified signatures:
/// `last_seen_at` is accurate to this.
pub const NOTE_INTERVAL_SECS: i64 = 3600;

/// Most federated entries under one registrable domain.
pub const MAX_FEDERATED_PER_GROUP: usize = 10;

/// Most providers remembered as recently written. Past it the memory is
/// forgotten, which costs at most one more write per provider.
const MAX_NOTED: usize = 10_000;

/// Most entries being written at once. A verified signature that finds
/// them all busy is not recorded; its provider's next one will be.
const MAX_RECORDING: usize = 4;

/// Why a change to the list was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    /// The request is not a valid change.
    #[error("{0}")]
    Invalid(String),
    /// The federation policy denies the peer.
    #[error("the federation policy denies this provider")]
    Denied,
    /// The federation policy has not loaded yet.
    #[error("the federation policy is still loading")]
    PolicyUnknown,
    /// The peer is already on the list as a manual entry.
    #[error("that provider is already on the list")]
    Duplicate,
    /// The peer is not on the list.
    #[error("no such known provider")]
    NotFound,
    /// The list is full of manual entries.
    #[error("the list holds at most {MAX_KNOWN_PROVIDERS} providers, all added by admins")]
    Full,
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// What [`KnownProviders::record`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// The entry was written: created, or its `last_seen_at` moved.
    Written,
    /// Nothing was written: the peer is this provider, or the policy does
    /// not permit it now (denied, or not loaded yet).
    NotPermitted,
    /// Nothing was written: the list is full of manual entries.
    Full,
}

/// What an admin add did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Added {
    /// A new entry.
    Created(StoredPeer),
    /// A federated entry, now manual.
    Pinned(StoredPeer),
}

/// The known-providers list. A clone is the same list.
#[derive(Clone)]
pub struct KnownProviders {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for KnownProviders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownProviders").finish_non_exhaustive()
    }
}

struct Inner {
    store: PeerStore,
    policy: Arc<FederationPolicy>,
    own: Authority,
    clock: Arc<dyn Clock>,
    /// Serializes changes in this process, so the bound holds.
    write: tokio::sync::Mutex<()>,
    /// When each provider's entry was last written for a verification.
    noted: Mutex<HashMap<Authority, i64>>,
    recording: Arc<Semaphore>,
}

impl KnownProviders {
    /// The list stored in `db`, for the provider `own`, judged by `policy`.
    pub fn new(
        db: Arc<Db>,
        policy: Arc<FederationPolicy>,
        own: Authority,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store: PeerStore::new(db),
                policy,
                own,
                clock,
                write: tokio::sync::Mutex::new(()),
                noted: Mutex::new(HashMap::new()),
                recording: Arc::new(Semaphore::new(MAX_RECORDING)),
            }),
        }
    }

    /// Every entry, by domain, with what the policy now says of it.
    pub async fn all(&self) -> Result<Vec<(StoredPeer, Decision)>, DbError> {
        Ok(self
            .inner
            .store
            .all()
            .await?
            .into_iter()
            .map(|p| {
                let decision = self.inner.policy.decide(&p.domain);
                (p, decision)
            })
            .collect())
    }

    /// The entries the policy permits now, by domain: what is shared and
    /// fetched from. Empty while the policy has not loaded, since an
    /// unloaded policy decides every other domain `Unknown`.
    pub async fn permitted(&self) -> Result<Vec<StoredPeer>, DbError> {
        Ok(self
            .all()
            .await?
            .into_iter()
            .filter(|(_, d)| *d == Decision::Permitted)
            .map(|(p, _)| p)
            .collect())
    }

    /// Record that a remote actor of `domain` verified at `now`: a new
    /// federated entry, or the entry's `last_seen_at`.
    pub async fn record(&self, domain: &Authority, now: i64) -> Result<Recorded, DbError> {
        let inner = &self.inner;
        if !self.may_record(domain) {
            return Ok(Recorded::NotPermitted);
        }
        let _write = inner.write.lock().await;
        if inner.store.get(domain).await?.is_some() {
            inner.store.touch(domain, now).await?;
            return Ok(Recorded::Written);
        }
        if !self.make_room(Some(domain)).await? {
            tracing::debug!(peer = %domain, "known-providers list full of manual entries");
            return Ok(Recorded::Full);
        }
        let peer = StoredPeer {
            domain: domain.clone(),
            source: PeerSource::Federated,
            name: String::new(),
            note: String::new(),
            added_by: String::new(),
            added_at: now,
            last_seen_at: now,
        };
        match inner.store.create(&peer).await {
            Ok(_) => {
                tracing::info!(peer = %domain, "learned a known provider");
                Ok(Recorded::Written)
            }
            // Another process recorded it meanwhile.
            Err(DbError::Conflict(_)) => {
                inner.store.touch(domain, now).await?;
                Ok(Recorded::Written)
            }
            Err(e) => Err(e),
        }
    }

    /// Whether a verified actor of `domain` may be recorded now: another
    /// provider the policy permits.
    fn may_record(&self, domain: &Authority) -> bool {
        *domain != self.inner.own && self.inner.policy.decide(domain) == Decision::Permitted
    }

    /// Add `req` as a manual entry by admin `by`, or pin the federated
    /// entry it names.
    pub async fn add(
        &self,
        req: &AddKnownProvider,
        by: &str,
        now: i64,
    ) -> Result<Added, PeerError> {
        let inner = &self.inner;
        let domain = self.canonical(&req.domain)?;
        let name = bounded(req.name.as_deref(), MAX_PEER_NAME_LEN, "a name")?;
        let note = bounded(req.note.as_deref(), MAX_PEER_NOTE_LEN, "a note")?;
        match inner.policy.decide(&domain) {
            Decision::Permitted => {}
            Decision::Denied => return Err(PeerError::Denied),
            Decision::Unknown => return Err(PeerError::PolicyUnknown),
        }
        let peer = StoredPeer {
            domain,
            source: PeerSource::Manual,
            name,
            note,
            added_by: by.to_owned(),
            added_at: now,
            last_seen_at: now,
        };
        let _write = inner.write.lock().await;
        if let Some(existing) = inner.store.get(&peer.domain).await? {
            if existing.source == PeerSource::Manual {
                return Err(PeerError::Duplicate);
            }
            return match inner.store.pin(&peer).await? {
                Some(pinned) => Ok(Added::Pinned(pinned)),
                None => Err(PeerError::NotFound),
            };
        }
        if !self.make_room(None).await? {
            return Err(PeerError::Full);
        }
        match inner.store.create(&peer).await {
            Ok(created) => Ok(Added::Created(created)),
            Err(DbError::Conflict(_)) => Err(PeerError::Duplicate),
            Err(e) => Err(e.into()),
        }
    }

    /// Remove the entry for `domain`, returning it. A federated peer is
    /// learned again at its next verified signature; the federation policy
    /// is how to keep one away.
    pub async fn remove(&self, domain: &str) -> Result<StoredPeer, PeerError> {
        let inner = &self.inner;
        let domain = Authority::canonicalize(domain.trim()).map_err(|_| PeerError::NotFound)?;
        let _write = inner.write.lock().await;
        let peer = inner.store.get(&domain).await?.ok_or(PeerError::NotFound)?;
        inner.store.remove(&domain).await?;
        // Forget that it was written lately, so it is learned again at its
        // next verification rather than an hour later.
        inner.noted().remove(&domain);
        Ok(peer)
    }

    /// The canonical authority `raw` names, if this provider may list it.
    fn canonical(&self, raw: &str) -> Result<Authority, PeerError> {
        let domain = Authority::canonicalize(raw.trim())
            .map_err(|e| PeerError::Invalid(format!("`domain` is not an authority: {e}")))?;
        if domain == self.inner.own {
            return Err(PeerError::Invalid(
                "this provider is not its own known provider".to_owned(),
            ));
        }
        Ok(domain)
    }

    /// Whether the list has room for one more entry, evicting a federated
    /// entry if need be. For a new federated entry (`federated` names it)
    /// whose registrable domain already holds [`MAX_FEDERATED_PER_GROUP`]
    /// federated entries, that group's entry seen longest ago goes;
    /// otherwise, when the list is full, the federated entry seen longest
    /// ago. Call under `write`.
    async fn make_room(&self, federated: Option<&Authority>) -> Result<bool, DbError> {
        let all = self.inner.store.all().await?;
        let candidates = all.iter().filter(|p| p.source == PeerSource::Federated);
        if let Some(domain) = federated {
            let group = registrable_group(domain.as_str());
            let mates: Vec<&StoredPeer> = candidates
                .clone()
                .filter(|p| registrable_group(p.domain.as_str()) == group)
                .collect();
            if mates.len() >= MAX_FEDERATED_PER_GROUP {
                if let Some(oldest) = seen_longest_ago(mates) {
                    tracing::info!(peer = %oldest.domain, group, "evicting a known provider: its registrable domain is at its cap");
                    self.evict(&oldest.domain).await?;
                }
                return Ok(true);
            }
        }
        if all.len() < MAX_KNOWN_PROVIDERS {
            return Ok(true);
        }
        let Some(oldest) = seen_longest_ago(candidates) else {
            return Ok(false);
        };
        tracing::info!(peer = %oldest.domain, "evicting the known provider seen longest ago");
        self.evict(&oldest.domain).await?;
        Ok(true)
    }

    async fn evict(&self, domain: &Authority) -> Result<(), DbError> {
        self.inner.store.remove(domain).await?;
        self.inner.noted().remove(domain);
        Ok(())
    }
}

impl Inner {
    fn noted(&self) -> std::sync::MutexGuard<'_, HashMap<Authority, i64>> {
        self.noted.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PeerSink for KnownProviders {
    /// A provider is marked as noted when its write is started, so the
    /// verifications that follow do not each start one. The mark is taken
    /// back unless the entry was written ([`Recorded::Written`]) or the
    /// list is full of manual entries ([`Recorded::Full`]: then the mark
    /// spaces out retries, each of which would read the whole list). A
    /// peer the policy does not permit (denied, or not loaded yet) is
    /// never marked.
    fn verified(&self, provider: &Authority) {
        let inner = &self.inner;
        let now = inner.clock.now().unix_timestamp();
        if !self.may_record(provider) {
            return;
        }
        {
            let mut noted = inner.noted();
            if noted
                .get(provider)
                .is_some_and(|at| now - at < NOTE_INTERVAL_SECS)
            {
                return;
            }
            let Ok(permit) = inner.recording.clone().try_acquire_owned() else {
                return;
            };
            if noted.len() >= MAX_NOTED {
                noted.clear();
            }
            noted.insert(provider.clone(), now);
            let this = self.clone();
            let provider = provider.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match this.record(&provider, now).await {
                    Ok(Recorded::Written | Recorded::Full) => {}
                    Ok(Recorded::NotPermitted) => {
                        this.inner.noted().remove(&provider);
                    }
                    Err(e) => {
                        tracing::warn!(peer = %provider, error = %e, "recording a known provider failed");
                        this.inner.noted().remove(&provider);
                    }
                }
            });
        }
    }
}

/// `raw` trimmed, if it is at most `max` bytes with no control characters.
fn bounded(raw: Option<&str>, max: usize, what: &str) -> Result<String, PeerError> {
    let value = raw.map(str::trim).unwrap_or("");
    if value.len() > max {
        return Err(PeerError::Invalid(format!("{what} is at most {max} bytes")));
    }
    if value.chars().any(char::is_control) {
        return Err(PeerError::Invalid(format!(
            "{what} may not hold control characters"
        )));
    }
    Ok(value.to_owned())
}

/// The entry of `peers` seen longest ago (ties: the first domain).
fn seen_longest_ago<'a>(peers: impl IntoIterator<Item = &'a StoredPeer>) -> Option<&'a StoredPeer> {
    peers.into_iter().min_by(|a, b| {
        a.last_seen_at
            .cmp(&b.last_seen_at)
            .then_with(|| a.domain.as_str().cmp(b.domain.as_str()))
    })
}
