//! Push subscriptions in rhypedb (`PushSubscription` in `schema.rhype`): one
//! row per endpoint, keyed by its hash.
//!
//! Every subscribe writes a fresh `rev`. Whatever is decided about a row
//! read earlier (it is dead, it failed, it is one too many, the caller may
//! take it) is written only if the row still has the `rev` read, so it never
//! touches a subscription made meanwhile.

use std::fmt;
use std::sync::Arc;

use ofscp_core::Actor;
use serde::Deserialize;

use super::encrypt::Recipient;
use super::request::Endpoint;
use crate::db::{Db, DbError, Ql, doc};
use crate::messages::locks::ChannelLocks;

/// Most subscriptions a user keeps: subscribing one more drops the one
/// subscribed longest ago.
pub const MAX_PER_USER: usize = 8;
/// Rows of one user read at once. There are more than [`MAX_PER_USER`] only
/// if dropping one failed.
const READ_CAP: usize = 64;
/// Tries at writing a subscription whose row others write or delete
/// meanwhile.
const UPSERT_ATTEMPTS: usize = 8;

/// What kind of failure `e` is. Push code logs this and never the error: a
/// database's own message can repeat stored values.
pub fn class(e: &DbError) -> &'static str {
    e.kind()
}

/// A stored subscription. `Debug` shows only its id.
#[derive(Clone, Deserialize)]
pub struct StoredSubscription {
    /// Its endpoint's hash.
    pub key: String,
    /// Its id (`psh_…`).
    pub id: String,
    /// Whose it is.
    pub owner: String,
    endpoint: String,
    p256dh: String,
    auth: String,
    /// The VAPID public key it was made with.
    pub vapid: String,
    /// The device key that signed the subscribe that wrote it.
    pub key_id: String,
    /// Which subscribe wrote it.
    pub rev: String,
    /// Pushes failed in a row.
    pub failures: i64,
    /// Nothing is sent before this time (unix seconds).
    pub skip_until: i64,
    /// When it was last subscribed (unix milliseconds), later than every
    /// other of its owner subscribed before it.
    updated_at: i64,
}

impl fmt::Debug for StoredSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSubscription")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl StoredSubscription {
    /// Where pushes go and how they are encrypted; `None` only if the row
    /// was not written by this code.
    pub fn target(&self) -> Option<(Endpoint, Recipient)> {
        Some((
            Endpoint::parse(&self.endpoint).ok()?,
            Recipient::parse(&self.p256dh, &self.auth)?,
        ))
    }

    /// When it was last subscribed (unix milliseconds).
    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }
}

/// Storage for push subscriptions.
pub struct SubscriptionStore {
    db: Arc<Db>,
    /// One subscribe per user at a time, so each sees the rows of those
    /// before it when it trims.
    users: ChannelLocks,
}

fn by_key(key: &str) -> Ql {
    Ql::new("PushSubscription.filter(.key == ").str(key)
}

fn by_rev(s: &StoredSubscription) -> Ql {
    by_key(&s.key).raw(" && .rev == ").str(&s.rev)
}

impl SubscriptionStore {
    /// Subscriptions stored in `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self {
            db,
            users: ChannelLocks::default(),
        }
    }

    /// `owner`'s subscriptions, the most recently subscribed first, at most
    /// [`MAX_PER_USER`].
    pub async fn of(&self, owner: &Actor) -> Result<Vec<StoredSubscription>, DbError> {
        let mut rows = self.rows(owner).await?;
        rows.truncate(MAX_PER_USER);
        Ok(rows)
    }

    async fn rows(&self, owner: &Actor) -> Result<Vec<StoredSubscription>, DbError> {
        let q = Ql::new("PushSubscription.filter(.owner == ")
            .str(&owner.to_string())
            .raw(").limit(")
            .uint(READ_CAP as u64)
            .raw(")");
        let mut rows: Vec<StoredSubscription> = self
            .db
            .fetch(&q)
            .await?
            .into_iter()
            .map(|r| r.data)
            .collect();
        rows.sort_by(|a, b| (b.updated_at, b.id.as_str()).cmp(&(a.updated_at, a.id.as_str())));
        Ok(rows)
    }

    /// `s`'s row, if it is still the same subscription: not deleted, not
    /// subscribed again and not another user's.
    pub async fn still(&self, s: &StoredSubscription) -> Result<bool, DbError> {
        let q = by_rev(s).raw(" && .owner == ").str(&s.owner).raw(")");
        Ok(!self.db.fetch::<StoredSubscription>(&q).await?.is_empty())
    }

    /// Bind `endpoint` to `owner` and their device key `key_id`, with `keys`,
    /// at `now_ms`, and drop what that puts over [`MAX_PER_USER`]. Returns
    /// the subscription's id, or `None`, with nothing changed, if the
    /// endpoint is another user's and `keys` does not hold its secret
    /// (lost-conn/ofscp#49 §10.3).
    pub async fn subscribe(
        &self,
        (owner, key_id): (&Actor, &str),
        endpoint: &Endpoint,
        keys: &Recipient,
        vapid: &str,
        now_ms: i64,
    ) -> Result<Option<String>, DbError> {
        let _turn = self.users.lock(&owner.to_string()).await;
        let mut others = self.rows(owner).await?;
        // Later than every other, also of those made at the same moment:
        // the order is what decides which one a new one drops.
        let at = others
            .first()
            .map_or(now_ms, |r| now_ms.max(r.updated_at.saturating_add(1)));
        let Some(saved) = self
            .upsert((owner, key_id), endpoint, keys, vapid, at)
            .await?
        else {
            return Ok(None);
        };
        others.retain(|r| r.key != saved.key);
        for old in others.iter().skip(MAX_PER_USER - 1) {
            // Pushes go to the newest `MAX_PER_USER` only, so a row left
            // behind is never sent to; the next subscribe drops it.
            if let Err(e) = self.delete(old).await {
                tracing::warn!(
                    error = class(&e),
                    "dropping an old push subscription failed"
                );
            }
        }
        Ok(Some(saved.id))
    }

    async fn upsert(
        &self,
        (owner, key_id): (&Actor, &str),
        endpoint: &Endpoint,
        keys: &Recipient,
        vapid: &str,
        at: i64,
    ) -> Result<Option<StoredSubscription>, DbError> {
        let key = endpoint.key();
        let owner = owner.to_string();
        let (p256dh, auth) = keys.encoded();
        let rev = doc::new_id("rev_")?;
        let fields = |q: Ql| {
            q.raw("owner: ")
                .actor(&owner)
                .raw(", endpoint: ")
                .str(&endpoint.url())
                .raw(", p256dh: ")
                .str(&p256dh)
                .raw(", auth: ")
                .str(&auth)
                .raw(", vapid: ")
                .str(vapid)
                .raw(", key_id: ")
                .str(key_id)
                .raw(", rev: ")
                .str(&rev)
                .raw(", failures: 0, skip_until: 0, updated_at: ")
                .int(at)
        };
        for _ in 0..UPSERT_ATTEMPTS {
            let read = by_key(&key).raw(")");
            let current = self.db.fetch::<StoredSubscription>(&read).await?.pop();
            if let Some(s) = current.map(|r| r.data) {
                // Only whoever has the secret the browser made may take
                // another user's endpoint.
                if s.owner != owner && !keys.has_auth(&s.auth) {
                    return Ok(None);
                }
                // `rev`: what was just decided holds only for the owner and
                // the secret that were read.
                // An update of the one row the `@unique` key selects, so
                // that it can be guarded (`Ql::update_one`).
                let update = Ql::update_one(
                    "PushSubscription",
                    Ql::new(".key == ")
                        .str(&s.key)
                        .raw(" && .rev == ")
                        .str(&s.rev),
                    fields(Ql::new("")),
                );
                let updated = self.db.write_one_object_as(&update).await?;
                if let Some(row) = updated.into_iter().next() {
                    return Ok(Some(row.data));
                }
                // Subscribed again or deleted since: decide again.
                continue;
            }
            let create = fields(
                Ql::new("PushSubscription.create({ key: ")
                    .str(&key)
                    .raw(", id: ")
                    .str(&doc::new_id("psh_")?)
                    .raw(", "),
            )
            .raw(" })");
            match self.db.write_one_object_as(&create).await {
                Ok(rows) => {
                    return rows
                        .into_iter()
                        .next()
                        .map(|r| Some(r.data))
                        .ok_or_else(|| DbError::Decode("a create returned nothing".to_owned()));
                }
                // Someone else created it since the read: decide again.
                Err(DbError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(DbError::Contended("push subscription".to_owned()))
    }

    /// Remove `owner`'s subscription of `endpoint`, if there is one.
    pub async fn unsubscribe(&self, owner: &Actor, endpoint: &Endpoint) -> Result<(), DbError> {
        let q = by_key(&endpoint.key())
            .raw(" && .owner == ")
            .str(&owner.to_string())
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Delete `s`, unless it was subscribed again since it was read.
    pub async fn delete(&self, s: &StoredSubscription) -> Result<(), DbError> {
        let q = by_rev(s).raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Move every subscription of `from` to `to`, keeping its device key
    /// and registration time, then drop `to`'s least recently registered
    /// beyond [`MAX_PER_USER`] (§10.3 *Bounds*): a guest upgrade re-binds
    /// the device key, and its subscriptions go with it (§4.8.1).
    pub async fn move_owner(&self, from: &Actor, to: &Actor) -> Result<(), DbError> {
        let target = to.to_string();
        let _turn = self.users.lock(&target).await;
        loop {
            let moving = self.rows(from).await?;
            if moving.is_empty() {
                break;
            }
            for s in &moving {
                let q = by_rev(s)
                    .raw(" && .owner == ")
                    .str(&s.owner)
                    .raw(").update({ owner: ")
                    .str(&target)
                    .raw(" })");
                self.db.write_one_object(&q).await?;
            }
        }
        for old in self.rows(to).await?.iter().skip(MAX_PER_USER) {
            self.delete(old).await?;
        }
        Ok(())
    }

    /// All of `owner`'s rows, also those beyond [`MAX_PER_USER`] that a
    /// failed drop left (at most [`READ_CAP`]).
    pub async fn all_of(&self, owner: &Actor) -> Result<Vec<StoredSubscription>, DbError> {
        self.rows(owner).await
    }

    /// Record that pushes to `s` have failed `failures` times in a row and
    /// none goes before `skip_until`, unless it was subscribed again since
    /// it was read.
    pub async fn set_failures(
        &self,
        s: &StoredSubscription,
        failures: i64,
        skip_until: i64,
    ) -> Result<(), DbError> {
        let q = by_rev(s)
            .raw(").update({ failures: ")
            .int(failures)
            .raw(", skip_until: ")
            .int(skip_until)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}
