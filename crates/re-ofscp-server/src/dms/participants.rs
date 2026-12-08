//! Who takes part in a direct conversation (§7.4 *Non-participants answer
//! as unknown*; docs/decisions/0036, *Participants*).
//!
//! A `dmId` is a one-way hash of its two participants, so a provider finds
//! the counterparty of a caller in this order:
//!
//! 1. the `DmPair` recorded for the `dmId`, when it names the caller;
//! 2. for a local caller, the caller's own conversation entry, whose peer
//!    must derive the `dmId` with the caller (the only way to learn a
//!    remote counterparty);
//! 3. derivation over the provider's active local users. A hit records
//!    the `DmPair`, so the next lookup needs none; a miss is remembered
//!    for [`MISS_TTL_SECS`] (at most [`MISS_CAPACITY`] of them), so a
//!    caller probing `dmId`s cannot make every probe read every account.
//!
//! A caller is never their own counterparty, and a remote caller never
//! finds a local guest, which is not federated (§4.8).

use std::collections::HashMap;
use std::sync::Mutex;

use ofscp_core::{Actor, Authority, DmId};

use super::store::DmStore;
use crate::accounts::AccountStore;
use crate::db::DbError;

/// How long a derivation that found no one is remembered.
pub const MISS_TTL_SECS: i64 = 60;
/// The most misses remembered at once.
pub const MISS_CAPACITY: usize = 10_000;

/// Remembered misses: `(caller, dmId)` → when the memory ends (unix
/// seconds).
#[derive(Debug, Default)]
struct Misses(HashMap<(String, String), i64>);

impl Misses {
    fn hit(&self, key: &(String, String), now: i64) -> bool {
        self.0.get(key).is_some_and(|until| *until > now)
    }

    fn remember(&mut self, key: (String, String), now: i64) {
        if self.0.len() >= MISS_CAPACITY {
            self.0.retain(|_, until| *until > now);
        }
        // Still full of live misses: this one goes unremembered.
        if self.0.len() < MISS_CAPACITY {
            self.0.insert(key, now + MISS_TTL_SECS);
        }
    }
}

/// The participants rule, over this provider's users and DM rows.
#[derive(Debug)]
pub struct Participants {
    home: Authority,
    store: DmStore,
    accounts: AccountStore,
    misses: Mutex<Misses>,
}

impl Participants {
    /// The rule for `home`'s users (`accounts`), with the rows in `store`.
    pub fn new(home: Authority, store: DmStore, accounts: AccountStore) -> Self {
        Self {
            home,
            store,
            accounts,
            misses: Mutex::new(Misses::default()),
        }
    }

    /// `caller`'s counterparty in `dm_id`, at `now` (unix seconds): `None`
    /// when `caller` is not a participant this provider can find.
    pub async fn counterparty(
        &self,
        caller: &Actor,
        dm_id: &DmId,
        now: i64,
    ) -> Result<Option<Actor>, DbError> {
        if let Some(pair) = self.store.pair(dm_id).await? {
            return Ok(self.other_in(caller, pair));
        }
        if caller.is_local_to(&self.home)
            && let Some(entry) = self.store.entry(caller, dm_id).await?
            && entry.derives()
        {
            return Ok(Some(entry.peer));
        }
        self.derive_local(caller, dm_id, now).await
    }

    /// The other member of `pair` when `caller` is one of them, and the
    /// other is one `caller` may converse with.
    fn other_in(&self, caller: &Actor, [a, b]: [Actor; 2]) -> Option<Actor> {
        let other = if a == *caller {
            b
        } else if b == *caller {
            a
        } else {
            return None;
        };
        // A pair records only what a derivation found, which already
        // keeps a guest from a remote caller; a pair recorded while the
        // other was a local user is still held to that here.
        (other != *caller && self.reachable_by(caller, &other)).then_some(other)
    }

    /// Whether `other`, as a pair member, may be `caller`'s counterparty:
    /// a local guest is never a remote caller's.
    fn reachable_by(&self, caller: &Actor, other: &Actor) -> bool {
        caller.is_local_to(&self.home)
            || !other.is_local_to(&self.home)
            || !other.handle().starts_with(crate::accounts::GUEST_PREFIX)
    }

    /// The local user `u` (not `caller`) for whom `dm_id` derives from
    /// `{caller, u}`, if any, found by deriving it for every active local
    /// user (§7.4 *Sending*). A hit records the pair; a miss is
    /// remembered (module docs).
    pub async fn derive_local(
        &self,
        caller: &Actor,
        dm_id: &DmId,
        now: i64,
    ) -> Result<Option<Actor>, DbError> {
        let key = (caller.to_string(), dm_id.to_string());
        if self.lock().hit(&key, now) {
            return Ok(None);
        }
        let remote = !caller.is_local_to(&self.home);
        let accounts = self.accounts.active_accounts().await.map_err(store_error)?;
        let found = accounts
            .into_iter()
            .filter(|(_, guest)| !(remote && *guest))
            .filter_map(|(handle, _)| Actor::new(&handle, self.home.clone()).ok())
            .find(|u| u != caller && DmId::derive(caller, u) == *dm_id);
        match &found {
            Some(u) => self.store.put_pair(dm_id, caller, u).await?,
            None => self.lock().remember(key, now),
        }
        Ok(found)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Misses> {
        // A panic while holding it leaves only a cache behind.
        self.misses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// An account read's failure, as the database error it is.
fn store_error(e: crate::accounts::StoreError) -> DbError {
    match e {
        crate::accounts::StoreError::Db(e) => e,
        other => DbError::Query(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misses_are_bounded_and_expire() {
        let mut m = Misses::default();
        let key = |i: usize| (format!("a{i}@p.example"), format!("dm_{i}"));
        for i in 0..MISS_CAPACITY {
            m.remember(key(i), 100);
        }
        assert!(m.hit(&key(0), 100 + MISS_TTL_SECS - 1));
        assert!(!m.hit(&key(0), 100 + MISS_TTL_SECS));
        // Full of live misses: a new one is not remembered.
        m.remember(key(MISS_CAPACITY), 101);
        assert!(!m.hit(&key(MISS_CAPACITY), 101));
        // Once they expire, room is made.
        m.remember(key(MISS_CAPACITY), 100 + MISS_TTL_SECS);
        assert!(m.hit(&key(MISS_CAPACITY), 100 + MISS_TTL_SECS));
        assert_eq!(m.0.len(), 1);
    }
}
