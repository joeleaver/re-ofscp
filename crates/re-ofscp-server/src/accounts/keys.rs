//! Resolving signing keys (spec §4.5 step 6, §4.6).
//!
//! [`ProviderKeys`] answers for actors of this provider from the account
//! store, and hands remote actors to a remote resolver (`crate::remote_keys`,
//! docs/decisions/0006). Provider signatures are never verified, ours
//! included: no route accepts them (lost-conn/ofscp#42,
//! docs/decisions/0021).
//!
//! Local keys are cached briefly (positive results only). Revoking a key,
//! resetting a password or disabling an account invalidates the cache at
//! once, in the process that did it; a `fresh` lookup (the verifier's retry
//! after a failure, a WebSocket re-confirming its key) always reads the
//! store.
//!
//! What no invalidation reaches (another process over the same database,
//! a write that landed after its caller saw an error) is bounded by time
//! (docs/decisions/0033): a local key is relied on for at most
//! [`LOCAL_KEY_TTL_SECS`] after the store read that found it. The cache
//! keeps an entry no longer, and every answer carries
//! [`Lifetime::Until`] that read plus the TTL, so a WebSocket connection
//! re-confirms its key before then (`ws::lease`) and closes if it can't.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use ed25519_dalek::VerifyingKey;
use re_ofscp_types::{Actor, Authority};

use super::store::AccountStore;
use crate::signing::canonical::decode_public_key;
use crate::signing::{
    Clock, KeyError, KeyFuture, KeyResolver, Lifetime, ReconfirmFuture, Reconfirmed, Requester,
    Resolved, classify,
};

/// How long, in seconds, a local key may be relied on after the store read
/// that found it: cached for HTTP requests, held by a WebSocket connection.
/// This bounds how long a key stays usable in a process that no
/// invalidation reached (docs/decisions/0033).
pub const LOCAL_KEY_TTL_SECS: i64 = 60;
/// Most cached keys; past this the cache is cleared and refilled on demand.
const CACHE_MAX: usize = 10_000;
/// `Retry-After` when the account store cannot be read.
const STORE_RETRY_SECS: u64 = 2;

/// The account store could not be read: `503`, retry shortly.
fn store_unavailable(reason: String) -> KeyError {
    KeyError::Unavailable {
        reason,
        retry_after: STORE_RETRY_SECS,
    }
}

type CacheKey = (String, String);

/// The key cache and its invalidation epoch, under one lock.
///
/// A lookup notes the epoch before reading the store and inserts its result
/// only if the epoch is unchanged. Every invalidation bumps the epoch, so a
/// lookup that read a key just before it was revoked can never put it back
/// into the cache after the invalidation cleared it.
#[derive(Default)]
struct Cache {
    /// Each key with the unix second its store read began.
    entries: HashMap<CacheKey, (VerifyingKey, i64)>,
    epoch: u64,
}

/// Local keys from the account store; everything else from `remote`.
pub struct ProviderKeys {
    local: Authority,
    store: AccountStore,
    remote: Arc<dyn KeyResolver>,
    clock: Arc<dyn Clock>,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for ProviderKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderKeys")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl ProviderKeys {
    /// Resolve `local`'s actors from `store`, others via `remote`, timing
    /// cached keys by `clock` (the verifier's).
    pub fn new(
        local: Authority,
        store: AccountStore,
        remote: Arc<dyn KeyResolver>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            local,
            store,
            remote,
            clock,
            cache: Mutex::new(Cache::default()),
        }
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forget cached keys of `handle` (a key revoked, the account disabled),
    /// and stop any lookup already in flight from caching what it read.
    pub fn invalidate(&self, handle: &str) {
        let mut cache = self.cache();
        cache.epoch = cache.epoch.wrapping_add(1);
        cache.entries.retain(|(h, _), _| h != handle);
    }

    async fn resolve_local(
        &self,
        handle: &str,
        key_id: &str,
        fresh: bool,
    ) -> Result<Resolved, KeyError> {
        let cache_key = (handle.to_owned(), key_id.to_owned());
        // Taken before the read, so the lifetime never outlasts what the
        // read can vouch for.
        let read_at = self.now();
        let epoch = {
            let cache = self.cache();
            if !fresh
                && let Some((key, at)) = cache.entries.get(&cache_key)
                && (*at..at.saturating_add(LOCAL_KEY_TTL_SECS)).contains(&read_at)
            {
                return Ok(Resolved::cached(Some(*key)).lasting(until(*at)));
            }
            cache.epoch
        };
        let user = self
            .store
            .find_user(handle)
            .await
            .map_err(|e| store_unavailable(e.to_string()))?;
        let Some(user) = user.filter(|u| u.is_active()) else {
            return Ok(Resolved::authoritative(None));
        };
        // Only a key registered under the account's current credential
        // stamp: a password reset's one write kills the rest
        // (docs/decisions/0033).
        let Some(stored) = self
            .store
            .active_key(&user, key_id)
            .await
            .map_err(|e| store_unavailable(e.to_string()))?
        else {
            return Ok(Resolved::authoritative(None));
        };
        let key = decode_public_key(&stored.public_key)
            .map_err(|e| store_unavailable(format!("stored key {key_id} is unusable: {e}")))?;
        let mut cache = self.cache();
        // Invalidated since we read the store: return what we read for this
        // one request (it was valid when read), but never cache it.
        if cache.epoch == epoch {
            if cache.entries.len() >= CACHE_MAX {
                cache.entries.clear();
            }
            cache.entries.insert(cache_key, (key, read_at));
        }
        Ok(Resolved::authoritative(Some(key)).lasting(until(read_at)))
    }
}

/// How long a key found by a store read that began at `read_at` may be
/// relied on.
fn until(read_at: i64) -> Lifetime {
    Lifetime::Until(read_at.saturating_add(LOCAL_KEY_TTL_SECS))
}

impl KeyResolver for ProviderKeys {
    fn resolve<'a>(
        &'a self,
        actor: &'a Actor,
        key_id: &'a str,
        fresh: bool,
        requester: &'a Requester,
    ) -> KeyFuture<'a> {
        Box::pin(async move {
            if actor.is_local_to(&self.local) {
                self.resolve_local(actor.handle(), key_id, fresh).await
            } else {
                self.remote.resolve(actor, key_id, fresh, requester).await
            }
        })
    }

    fn reconfirm<'a>(
        &'a self,
        actor: &'a Actor,
        key_id: &'a str,
        key: &'a VerifyingKey,
        held: Lifetime,
        requester: &'a Requester,
    ) -> ReconfirmFuture<'a> {
        Box::pin(async move {
            if actor.is_local_to(&self.local) {
                match self.resolve(actor, key_id, true, requester).await {
                    Ok(r) => classify(r.key.as_ref(), key, r.lifetime),
                    Err(e) => Reconfirmed::Unconfirmed(e.to_string()),
                }
            } else {
                self.remote
                    .reconfirm(actor, key_id, key, held, requester)
                    .await
            }
        })
    }
}
