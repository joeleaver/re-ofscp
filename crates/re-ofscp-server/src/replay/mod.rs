//! The provider-wide replay store (spec §4.5 "Replay store", §8, §7.1).
//!
//! One instance guards every surface that accepts a request signature:
//! signed REST routes, and any route that comes to accept provider
//! signatures (§8.1; none does today, docs/decisions/0021). WebSocket
//! `authenticate` handshakes are recorded in it too, apart (below). Entries are keyed by *(signer kind, key id,
//! nonce)* so actor and provider key-id spaces cannot collide.
//!
//! Protocol (§4.5):
//! 1. [`ReplayStore::check_unseen`] at step 4 only *reads*: freshness and
//!    replay, whatever room is left.
//! 2. [`ReplayStore::check`] runs after step 5 and the §8 deny check, before
//!    any key is resolved. It also applies the restart warm-up and then the
//!    capacity limits, so only a request whose signature would be verified
//!    meets their `503` or `429` (docs/decisions/0001, "Order"). It only
//!    reads too.
//! 3. [`ReplayStore::record`] runs after the signature verified; it re-checks
//!    everything and inserts under one lock, so of two concurrent copies
//!    exactly one wins. Nothing else counts against a limit, so a forged
//!    request cannot use up the claimed signer's share.
//! 4. Each nonce is kept until its timestamp plus the skew window has passed,
//!    i.e. for as long as the timestamp could still be accepted.
//! 5. The store is bounded. When full it refuses (`503` + `Retry-After`)
//!    instead of evicting an unexpired entry, and that `503` takes
//!    precedence over a quota's `429`.
//!
//! **Pools and quotas.** A single global bound would let one signer, or one
//! hostile provider, fill the store and lock everyone out. So:
//! * local signers (actors of this provider) and remote signers fill two
//!   separate pools, each bounded; a full pool gets `503` for that side only,
//!   so remote traffic can never lock out local users or vice versa;
//! * each signer may hold at most `per_signer` live nonces (`429` past it);
//! * remote signers are also grouped by *registrable domain* (the ICANN
//!   section of the Public Suffix List, port ignored), each group holding
//!   at most `per_remote_domain` (`429` past it), so `a.evil.example`,
//!   `b.evil.example:8443`, … share one quota, and so do all the free
//!   names under a private-section suffix (`*.workers.dev`). Filling the
//!   remote pool takes many separately registered domains.
//!
//! Local-pool exhaustion needs many local accounts; account creation is rate
//! limited where accounts are created.
//!
//! **Restarts (warm-up).** The store is in memory, so a restart forgets
//! every nonce. A request recorded just before the restart can carry a
//! timestamp up to one skew window *after* it, so the store refuses every
//! signed request timestamped at or before `T0 + skew` (`T0` = the second the
//! store began; "at" because the previous process may have run in that same
//! second), answering `503` with `Retry-After` (spec §4.5 "Restarts").
//!
//! **Handshakes.** What protects a WebSocket `authenticate` is its
//! challenge nonce, server-issued for one connection and gone with it; the
//! record of it is optional, so neither the warm-up, a full pool nor a quota
//! touches it (§4.5, lost-conn/ofscp#49). [`ReplayStore::record_handshake`]
//! records it under the same lock and the same keys, but in a part of its
//! own ([`ReplayLimits::handshakes`]): it takes no room from signed requests
//! and counts toward no quota, and with no room it is skipped rather than
//! refused. See `docs/decisions/0001-replay-store.md`.

pub mod ledger;
mod quota;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use ledger::{LedgerError, NoLedger, NonceLedger, StoredNonce};
use quota::Counter;

use crate::registrable::registrable_group;

/// Who produced a signature. Part of the replay key (§4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignerKind {
    /// A user's device key (§4.4).
    Actor,
    /// A provider signing key (§8.1).
    Provider,
}

/// One nonce use, as presented to the store.
#[derive(Debug, Clone, Copy)]
pub struct NonceUse<'a> {
    /// Actor or provider.
    pub kind: SignerKind,
    /// The signer's identity: the canonical actor or provider authority.
    pub signer: &'a str,
    /// The signer's home authority (the actor's domain, or the provider).
    pub domain: &'a str,
    /// `X-OFSCP-Key-ID`.
    pub key_id: &'a str,
    /// `X-OFSCP-Nonce`.
    pub nonce: &'a str,
    /// `X-OFSCP-Timestamp`, unix seconds.
    pub signed_at: i64,
}

/// What [`ReplayStore::record`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    /// When the entry expires (unix seconds).
    pub expires: i64,
    /// The store clock the use was judged by (never behind any earlier
    /// decision). The ledger compares expiries against this, not a raw
    /// wall-clock reading.
    pub clock: i64,
}

/// Size limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayLimits {
    /// Live entries from local signers. Past this: `503` for local signers.
    pub local_total: usize,
    /// Live entries from remote signers. Past this: `503` for remote signers.
    pub remote_total: usize,
    /// Live entries per signer. Past this: `429` for that signer.
    pub per_signer: usize,
    /// Live entries per remote registrable domain. Past this: `429` for it.
    pub per_remote_domain: usize,
    /// Live entries of WebSocket handshakes, beside the two pools. Past
    /// this, a handshake is not recorded (and not refused).
    pub handshakes: usize,
}

/// Why a nonce was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    /// The *(kind, key id, nonce)* triple was already used.
    Replayed,
    /// The timestamp is no longer acceptable on the store's clock (it expired
    /// while the request was in flight, or another thread has already seen a
    /// later second).
    Expired,
    /// Still warming up after a restart (`503`).
    WarmingUp {
        /// Seconds until the warm-up ends.
        retry_after: u64,
    },
    /// The whole store is at capacity (`503`).
    Full {
        /// Seconds until the earliest entry expires.
        retry_after: u64,
    },
    /// This signer, or its remote domain, has used up its share (`429`).
    RateLimited {
        /// Seconds until one of its entries expires.
        retry_after: u64,
    },
}

/// A stored entry. Equality and hashing use only *(kind, key id, nonce)*;
/// the share is carried for bookkeeping.
#[derive(Debug)]
struct Entry {
    kind: SignerKind,
    key_id: Box<str>,
    nonce: Box<str>,
    share: Share,
}

/// What an entry is counted against.
#[derive(Debug, Clone)]
enum Share {
    /// A local signer's request: the local pool and the signer's quota.
    Local { signer: Arc<str> },
    /// A remote signer's request: the remote pool, and the quotas of the
    /// signer and of their registrable-domain group.
    Remote { signer: Arc<str>, group: Arc<str> },
    /// A WebSocket handshake: the handshakes' own part, and no quota.
    Handshake,
}

impl Share {
    fn signer(&self) -> Option<&Arc<str>> {
        match self {
            Self::Local { signer } | Self::Remote { signer, .. } => Some(signer),
            Self::Handshake => None,
        }
    }
}

impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.key_id == other.key_id && self.nonce == other.nonce
    }
}
impl Eq for Entry {}
impl Hash for Entry {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.kind.hash(state);
        self.key_id.hash(state);
        self.nonce.hash(state);
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// Entry → expiry (unix seconds; the entry is gone once `now >= expiry`).
    entries: HashMap<Arc<Entry>, i64>,
    /// Min-heap of expiries, for sweeping.
    expiry: BinaryHeap<Reverse<(i64, ArcByAddr)>>,
    signers: HashMap<(SignerKind, Arc<str>), Counter>,
    groups: HashMap<Arc<str>, Counter>,
    local: Counter,
    remote: Counter,
    handshakes: Counter,
    /// The latest "now" the store has been given. Every decision uses
    /// `max(now, high_water)`, so the store's clock never runs backwards:
    /// a caller holding an older reading (it read the clock, then waited for
    /// the lock) or a wall clock stepped back by NTP cannot sweep less than a
    /// previous caller already swept and so miss an entry that is gone
    /// (§4.5 "Restarts": expiry is measured on one clock).
    high_water: i64,
    /// Whether a clock regression is currently being reported (so the
    /// warning is logged once per episode, not once per request).
    regressed: bool,
}

/// Heap payload: ordered by address only, so the heap never compares
/// strings (expiry ties are broken arbitrarily, which is fine).
#[derive(Debug, Clone)]
struct ArcByAddr(Arc<Entry>);
impl PartialEq for ArcByAddr {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for ArcByAddr {}
impl PartialOrd for ArcByAddr {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ArcByAddr {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        Arc::as_ptr(&self.0).cmp(&Arc::as_ptr(&other.0))
    }
}

impl Inner {
    /// Move the store's clock to `max(now, high_water)`, sweep, and return it.
    fn advance(&mut self, now: i64) -> i64 {
        // A reading well behind the high-water mark means the wall clock was
        // stepped back (or had jumped forward and was corrected). Until real
        // time catches up, timestamps valid on the corrected clock are
        // refused as expired, which fails closed but needs an operator's eye.
        let lag = self.high_water - now;
        if lag > CLOCK_REGRESSION_ALERT_SECS && !self.regressed {
            self.regressed = true;
            tracing::warn!(
                lag_secs = lag,
                "server clock is behind the replay store's clock; signed requests \
                 timestamped before the store's clock minus the skew are refused \
                 until real time catches up"
            );
        } else if lag <= 0 && self.regressed {
            self.regressed = false;
            tracing::info!("server clock has caught up with the replay store's clock");
        }
        self.high_water = self.high_water.max(now);
        let now = self.high_water;
        self.sweep(now);
        now
    }

    fn sweep(&mut self, now: i64) {
        while let Some(Reverse((expires, _))) = self.expiry.peek() {
            if *expires > now {
                break;
            }
            let Some(Reverse((expires, ArcByAddr(entry)))) = self.expiry.pop() else {
                break;
            };
            self.entries.remove(&entry);
            if let Some(signer) = entry.share.signer() {
                let signer_key = (entry.kind, signer.clone());
                if self
                    .signers
                    .get_mut(&signer_key)
                    .is_some_and(|c| c.remove(expires))
                {
                    self.signers.remove(&signer_key);
                }
            }
            match &entry.share {
                Share::Remote { group, .. } => {
                    self.remote.remove(expires);
                    if self
                        .groups
                        .get_mut(group)
                        .is_some_and(|c| c.remove(expires))
                    {
                        self.groups.remove(group);
                    }
                }
                Share::Local { .. } => {
                    self.local.remove(expires);
                }
                Share::Handshake => {
                    self.handshakes.remove(expires);
                }
            }
        }
    }

    /// Insert `u` expiring at `expires`, with all bookkeeping.
    fn insert(&mut self, u: &NonceUse<'_>, share: Share, expires: i64) {
        let entry = Arc::new(Entry {
            kind: u.kind,
            key_id: u.key_id.into(),
            nonce: u.nonce.into(),
            share: share.clone(),
        });
        self.entries.insert(entry.clone(), expires);
        self.expiry.push(Reverse((expires, ArcByAddr(entry))));
        if let Some(signer) = share.signer() {
            self.signers
                .entry((u.kind, signer.clone()))
                .or_default()
                .add(expires);
        }
        match share {
            Share::Remote { group, .. } => {
                self.remote.add(expires);
                self.groups.entry(group).or_default().add(expires);
            }
            Share::Local { .. } => self.local.add(expires),
            Share::Handshake => self.handshakes.add(expires),
        }
    }

    fn contains(&self, u: &NonceUse<'_>) -> bool {
        self.entries.contains_key(&probe(u))
    }
}

/// A lookup key for `u` (the share is irrelevant to equality).
fn probe(u: &NonceUse<'_>) -> Entry {
    Entry {
        kind: u.kind,
        key_id: u.key_id.into(),
        nonce: u.nonce.into(),
        share: Share::Handshake,
    }
}

/// How far behind the replay store's clock a reading may fall before it is
/// reported as a clock regression.
const CLOCK_REGRESSION_ALERT_SECS: i64 = 5;

fn secs_until(at: i64, now: i64) -> u64 {
    u64::try_from(at - now).unwrap_or(1).max(1)
}

/// A bounded, fail-closed nonce store.
#[derive(Debug)]
pub struct ReplayStore {
    inner: Mutex<Inner>,
    limits: ReplayLimits,
    skew_secs: i64,
    /// `T0 + skew`: signed requests timestamped at or before it are refused.
    /// `i64::MIN` once the warm-up has ended (nonces restored from the
    /// persistent ledger, see [`ReplayStore::end_warm_up`]).
    warm_until: AtomicI64,
    local_domain: Box<str>,
}

impl ReplayStore {
    /// Create a store for a verifier accepting timestamps within `skew_secs`
    /// of now, which began at `started_at` (unix seconds), on the provider
    /// whose canonical authority is `local_domain`.
    pub fn new(limits: ReplayLimits, skew_secs: i64, started_at: i64, local_domain: &str) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            limits,
            skew_secs,
            warm_until: AtomicI64::new(started_at + skew_secs),
            local_domain: local_domain.into(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave a half-applied insert
        // visible to callers in a way that weakens replay protection: an
        // entry is inserted into `entries` before any bookkeeping. Recover.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The restart warm-up gate alone (§4.5 *Restarts*): `WarmingUp` for a
    /// signed request whose timestamp is not past T₀ + skew.
    fn warm_up(&self, u: &NonceUse<'_>, now: i64) -> Result<(), ReplayError> {
        let warm_until = self.warm_until.load(Ordering::SeqCst);
        if u.signed_at <= warm_until {
            return Err(ReplayError::WarmingUp {
                retry_after: secs_until(warm_until.saturating_add(1), now),
            });
        }
        Ok(())
    }

    /// End the restart warm-up. Call only once every nonce the previous
    /// process could have accepted is back in the store (restored from the
    /// persistent ledger), so nothing can be replayed across the restart.
    pub fn end_warm_up(&self) {
        self.warm_until.store(i64::MIN, Ordering::SeqCst);
    }

    /// Advance the store's clock to at least `now` and return it: the
    /// never-decreasing "now" every decision uses (see `Inner::high_water`).
    /// The ledger purges by this clock, and persists it.
    pub fn clock(&self, now: i64) -> i64 {
        self.lock().advance(now)
    }

    /// Raise the store's clock to at least `t` (the clock a previous process
    /// persisted), so a nonce it already purged as expired stays expired here
    /// even if this process's wall clock reads earlier.
    pub fn raise_clock(&self, t: i64) {
        self.lock().advance(t);
    }

    /// Whether the restart warm-up is still in force.
    pub fn warming_up(&self) -> bool {
        self.warm_until.load(Ordering::SeqCst) != i64::MIN
    }

    /// Load nonces recorded before a restart. Entries already expired at
    /// `now`, or already present, are skipped; limits are not applied (each
    /// was admitted when first recorded). Returns how many were restored.
    pub fn restore(&self, nonces: impl IntoIterator<Item = StoredNonce>, now: i64) -> usize {
        let mut inner = self.lock();
        let now = inner.advance(now);
        let mut restored = 0;
        for n in nonces {
            let u = n.as_use();
            if n.expires <= now || inner.contains(&u) {
                continue;
            }
            let share = self.share(&u);
            inner.insert(&u, share, n.expires);
            restored += 1;
        }
        restored
    }

    fn is_remote(&self, u: &NonceUse<'_>) -> bool {
        *u.domain != *self.local_domain
    }

    /// What a signed request's use counts against.
    fn share(&self, u: &NonceUse<'_>) -> Share {
        let signer = Arc::from(u.signer);
        if self.is_remote(u) {
            Share::Remote {
                signer,
                group: Arc::from(registrable_group(u.domain)),
            }
        } else {
            Share::Local { signer }
        }
    }

    /// The pool `u`'s signer fills, and whether it is full.
    fn pool<'i>(&self, inner: &'i Inner, u: &NonceUse<'_>) -> (&'i Counter, bool) {
        let (pool, cap) = if self.is_remote(u) {
            (&inner.remote, self.limits.remote_total)
        } else {
            (&inner.local, self.limits.local_total)
        };
        (pool, pool.total() >= cap)
    }

    /// Refuse if `u`'s pool is full (`503`), or its signer or remote group is
    /// over its share (`429`). A full pool is answered first
    /// (§4.5 *Replay store capacity*, lost-conn/ofscp#49). `Retry-After` is the latest of the
    /// earliest expiries among everything that refused, so retrying then can
    /// succeed.
    fn admit(&self, inner: &Inner, u: &NonceUse<'_>, now: i64) -> Result<(), ReplayError> {
        let remote = self.is_remote(u);
        let (pool, full) = self.pool(inner, u);
        let signer = inner
            .signers
            .get(&(u.kind, Arc::from(u.signer)))
            .filter(|c| c.total() >= self.limits.per_signer);
        let group = if remote {
            inner.groups.get(registrable_group(u.domain).as_str())
        } else {
            None
        }
        .filter(|c| c.total() >= self.limits.per_remote_domain);

        let retry_at = [full.then_some(pool), signer, group]
            .into_iter()
            .flatten()
            .map(|c| c.earliest().unwrap_or(now + 1))
            .max();
        let Some(retry_at) = retry_at else {
            return Ok(());
        };
        let retry_after = secs_until(retry_at, now);
        Err(if full {
            ReplayError::Full { retry_after }
        } else {
            ReplayError::RateLimited { retry_after }
        })
    }

    /// Whether `u`'s timestamp is still acceptable at the store's `now`.
    fn fresh(&self, u: &NonceUse<'_>, now: i64) -> Result<(), ReplayError> {
        if u.signed_at + self.skew_secs < now {
            Err(ReplayError::Expired)
        } else {
            Ok(())
        }
    }

    /// Step 4: is the timestamp still fresh, and the nonce unused? Records
    /// nothing, and looks at neither the warm-up nor the capacity limits: a
    /// request answered without verifying its signature meets neither.
    /// Pair it with [`check`](Self::check) before a key is resolved.
    pub fn check_unseen(&self, u: &NonceUse<'_>, now: i64) -> Result<(), ReplayError> {
        let mut inner = self.lock();
        let now = inner.advance(now);
        self.unseen(&inner, u, now)
    }

    /// Would [`record`](Self::record) accept this use now? Records nothing.
    /// For the start of step 6: once the request is known to need its
    /// signature verified, and before any key is resolved for it.
    pub fn check(&self, u: &NonceUse<'_>, now: i64) -> Result<(), ReplayError> {
        self.vet(&mut self.lock(), u, now).map(|_| ())
    }

    fn unseen(&self, inner: &Inner, u: &NonceUse<'_>, now: i64) -> Result<(), ReplayError> {
        self.fresh(u, now)?;
        if inner.contains(u) {
            return Err(ReplayError::Replayed);
        }
        Ok(())
    }

    /// Every check on a use, in order: freshness and replay (step 4), the
    /// warm-up, then quotas and capacity. Returns the store clock it was
    /// judged by.
    fn vet(&self, inner: &mut Inner, u: &NonceUse<'_>, now: i64) -> Result<i64, ReplayError> {
        // Read before looking the nonce up: if the warm-up has ended by
        // here, every restored nonce is already in the store.
        let warm_up = self.warm_up(u, now);
        let now = inner.advance(now);
        self.unseen(inner, u, now)?;
        warm_up?;
        self.admit(inner, u, now)?;
        Ok(now)
    }

    /// After a signed request's signature verified: atomically re-check everything, and
    /// record. Pass a fresh clock reading; the store also never lets its
    /// clock run backwards (see `Inner::high_water`). Returns the entry's
    /// expiry and the store clock it was judged by, for the ledger.
    pub fn record(&self, u: &NonceUse<'_>, now: i64) -> Result<Recorded, ReplayError> {
        let mut inner = self.lock();
        let now = self.vet(&mut inner, u, now)?;
        let expires = self.expiry(u);
        let share = self.share(u);
        inner.insert(u, share, expires);
        Ok(Recorded {
            expires,
            clock: now,
        })
    }

    /// When `u`'s entry expires: accepted while `now <= signed_at + skew`,
    /// so gone at the second after. Later than any `now` at which `u` is
    /// fresh.
    fn expiry(&self, u: &NonceUse<'_>) -> i64 {
        u.signed_at + self.skew_secs + 1
    }

    /// After a WebSocket handshake's signature verified: atomically re-check
    /// freshness and replay, and record the use if the store has room for
    /// it, in the handshakes' own part (§4.5 *Replay store*,
    /// lost-conn/ofscp#49). With no room (that part, or the signer's pool,
    /// is full) the record is skipped and the handshake goes on: its
    /// challenge nonce is what keeps it from being replayed. No warm-up and
    /// no quota applies. Whether it was recorded.
    pub fn record_handshake(&self, u: &NonceUse<'_>, now: i64) -> Result<bool, ReplayError> {
        let mut inner = self.lock();
        let now = inner.advance(now);
        self.unseen(&inner, u, now)?;
        let (_, full) = self.pool(&inner, u);
        if full || inner.handshakes.total() >= self.limits.handshakes {
            return Ok(false);
        }
        let expires = self.expiry(u);
        inner.insert(u, Share::Handshake, expires);
        Ok(true)
    }

    /// Number of live entries (for metrics and tests).
    pub fn len(&self, now: i64) -> usize {
        let mut inner = self.lock();
        inner.advance(now);
        inner.entries.len()
    }

    /// Whether the store holds no live entries.
    pub fn is_empty(&self, now: i64) -> bool {
        self.len(now) == 0
    }
}

#[cfg(test)]
mod tests;
