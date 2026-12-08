//! Recovery tokens in rhypedb (`RecoveryToken` in `schema.rhype`; §4.1.3,
//! lost-conn/ofscp#71; docs/decisions/0033).
//!
//! A token is `rt_` + 256 random bits from the operating system's CSPRNG,
//! base64url. Only its SHA-256 is stored, and tokens are never logged. A
//! token is found by its hash with one `@unique` lookup, so its lookup time
//! does not depend on how much of a guess matches a real token; the stored
//! hash is then compared to the presented one in constant time as well.
//!
//! - **Single use:** `used` goes from false to true once, by a guarded
//!   update (compare-and-set per object, decision 0012), so of two
//!   concurrent redemptions exactly one succeeds.
//! - **Superseded:** issuing a token for an account first marks its earlier
//!   unused tokens used, so only the latest works (#71 SHOULD).
//! - **One writer per account:** rhypedb has no multi-object transactions,
//!   so issuing (invalidate, then create) and redeeming (consume,
//!   invalidate, reset) take the account's lock ([`RecoveryTokens::lock`]),
//!   one per handle in this process. Two concurrent issues (a mailed one
//!   and an admin's) then leave exactly one live token, and no token is
//!   issued or redeemed in the middle of a reset.
//! - **Short-lived:** [`EMAIL_TTL_SECS`] for a mailed token,
//!   [`ADMIN_TTL_SECS`] for one an admin hands over (#71: SHOULD expire
//!   within one hour).
//! - Expired rows are deleted whenever a token is issued.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::OwnedMutexGuard;

use crate::db::{Db, DbError, Ql};
use crate::messages::locks::ChannelLocks;

/// Prefix of every recovery token (illustrative only, for clients: #71).
pub const TOKEN_PREFIX: &str = "rt_";

/// How long a mailed token works.
pub const EMAIL_TTL_SECS: i64 = 15 * 60;

/// How long an admin-issued token works.
pub const ADMIN_TTL_SECS: i64 = 60 * 60;

/// Longest token looked up. Ours are 46 characters; anything much longer is
/// not one of ours and is refused without a lookup.
const MAX_TOKEN_LEN: usize = 128;

/// Who issued a token (`RecoveryToken.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Mailed by `POST /api/auth/recover`.
    Email,
    /// Issued by an admin, handed over out of band.
    Admin,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Admin => "admin",
        }
    }

    /// The lifetime of a token of this kind.
    pub fn ttl_secs(self) -> i64 {
        match self {
            Self::Email => EMAIL_TTL_SECS,
            Self::Admin => ADMIN_TTL_SECS,
        }
    }
}

/// A freshly issued token. The token appears only here: it is not stored.
#[derive(Clone, PartialEq, Eq)]
pub struct Issued {
    /// The token (`rt_…`).
    pub token: String,
    /// Its stored hash (the id an audit entry may name).
    pub token_hash: String,
    /// Unix seconds after which it no longer works.
    pub expires_at: i64,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("token_hash", &self.token_hash)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// An unused, unexpired token, as read from the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Live {
    /// Its stored hash.
    pub token_hash: String,
    /// The account it resets.
    pub handle: String,
}

#[derive(Deserialize)]
struct TokenRow {
    token_hash: String,
    handle: String,
}

/// The stored form of `token`: SHA-256, hex. `None` if `token` cannot be
/// one of ours (wrong prefix or implausibly long), so it is never looked up.
pub fn token_hash(token: &str) -> Option<String> {
    if !token.starts_with(TOKEN_PREFIX) || token.len() > MAX_TOKEN_LEN {
        return None;
    }
    Some(hex_sha256(token))
}

fn hex_sha256(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh token: `rt_` + 256 random bits, base64url.
fn new_token() -> Result<String, DbError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| DbError::Query(format!("random source: {e}")))?;
    Ok(format!("{TOKEN_PREFIX}{}", B64URL.encode(bytes)))
}

/// Recovery-token storage.
#[derive(Debug, Clone)]
pub struct RecoveryTokens {
    db: Arc<Db>,
    /// One lock per handle (see the module docs). Clones share them.
    locks: Arc<ChannelLocks>,
}

impl RecoveryTokens {
    /// A store over `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self {
            db,
            locks: Arc::new(ChannelLocks::default()),
        }
    }

    /// Wait for, and take, `handle`'s lock: the account's token writes and
    /// its reset happen one at a time. [`Self::issue`] takes it itself;
    /// a caller holding it must not call `issue`.
    pub async fn lock(&self, handle: &str) -> OwnedMutexGuard<()> {
        self.locks.lock(handle).await
    }

    /// Issue a token of `kind` for `handle` at `now`, superseding the
    /// account's earlier unused tokens. `created_by` is the issuing admin
    /// (empty for a mailed token). Runs under `handle`'s lock, so of two
    /// concurrent issues the later one's invalidation sees the earlier
    /// one's token, and only one token is left live.
    pub async fn issue(
        &self,
        handle: &str,
        kind: Kind,
        created_by: &str,
        now: i64,
    ) -> Result<Issued, DbError> {
        let _serial = self.lock(handle).await;
        self.purge(now).await?;
        self.invalidate_all(handle).await?;
        let expires_at = now + kind.ttl_secs();
        // A random 256-bit token colliding is astronomically unlikely; the
        // @unique hash makes it harmless, and one retry covers it.
        for _ in 0..2 {
            let token = new_token()?;
            let token_hash = hex_sha256(&token);
            let q = Ql::new("RecoveryToken.create({ token_hash: ")
                .str(&token_hash)
                .raw(", handle: ")
                .str(handle)
                .raw(", kind: ")
                .str(kind.as_str())
                .raw(", created_by: ")
                .str(created_by)
                .raw(", created_at: ")
                .unix_seconds(now)
                .raw(", expires_at: ")
                .unix_seconds(expires_at)
                .raw(", used: false })");
            match self.db.write_one::<TokenRow>(&q).await {
                Ok(_) => {
                    return Ok(Issued {
                        token,
                        token_hash,
                        expires_at,
                    });
                }
                Err(DbError::Conflict(_)) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(DbError::Query(
            "could not allocate a unique recovery token".to_owned(),
        ))
    }

    /// The unused token with `token_hash`, if it is unexpired at `now`.
    pub async fn find_live(&self, token_hash: &str, now: i64) -> Result<Option<Live>, DbError> {
        let q = Ql::new("RecoveryToken.filter(.token_hash == ")
            .str(token_hash)
            .raw(" && .used == false && .expires_at > ")
            .unix_seconds(now)
            .raw(")");
        Ok(self
            .db
            .fetch::<TokenRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data)
            // The index found it by equality; compare again without a
            // data-dependent early exit, as defence in depth.
            .find(|r| bool::from(r.token_hash.as_bytes().ct_eq(token_hash.as_bytes())))
            .map(|r| Live {
                token_hash: r.token_hash,
                handle: r.handle,
            }))
    }

    /// Spend the token with `token_hash` for `handle`, if it is still
    /// unused and unexpired at `now`. Of two concurrent calls, exactly one
    /// gets `true`.
    pub async fn consume(&self, token_hash: &str, handle: &str, now: i64) -> Result<bool, DbError> {
        let q = Ql::new("RecoveryToken.filter(.token_hash == ")
            .str(token_hash)
            .raw(" && .handle == ")
            .str(handle)
            .raw(" && .used == false && .expires_at > ")
            .unix_seconds(now)
            .raw(").update({ used: true })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Mark the token with `token_hash` used, if it is not already (a
    /// mailed token whose mail could not be sent).
    pub async fn invalidate(&self, token_hash: &str) -> Result<(), DbError> {
        let q = Ql::new("RecoveryToken.filter(.token_hash == ")
            .str(token_hash)
            .raw(" && .used == false).update({ used: true })");
        self.db.write_rows(&q).await.map(|_| ())
    }

    /// Mark every unused token of `handle` used (superseded, or a reset).
    pub async fn invalidate_all(&self, handle: &str) -> Result<(), DbError> {
        let q = Ql::new("RecoveryToken.filter(.handle == ")
            .str(handle)
            .raw(" && .used == false).update({ used: true })");
        self.db.write_rows(&q).await.map(|_| ())
    }

    /// Delete the tokens that expired by `now`.
    pub async fn purge(&self, now: i64) -> Result<(), DbError> {
        let q = Ql::new("RecoveryToken.filter(.expires_at <= ")
            .unix_seconds(now)
            .raw(").delete()");
        self.db.execute(&q).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_random_and_prefixed() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert!(a.starts_with(TOKEN_PREFIX));
        assert_eq!(a.len(), 3 + 43, "256 bits, base64url");
        assert_ne!(a, b);
    }

    #[test]
    fn only_plausible_tokens_are_hashed() {
        let t = new_token().unwrap();
        let h = token_hash(&t).unwrap();
        assert_eq!(h.len(), 64);
        assert_eq!(token_hash(&t), Some(h));
        assert_eq!(token_hash("bt_abc"), None);
        assert_eq!(token_hash(""), None);
        assert_eq!(token_hash(&format!("rt_{}", "a".repeat(200))), None);
    }

    #[test]
    fn mailed_tokens_live_fifteen_minutes_and_admin_ones_an_hour() {
        assert_eq!(Kind::Email.ttl_secs(), 900);
        assert_eq!(Kind::Admin.ttl_secs(), 3600);
    }

    #[test]
    fn debug_never_shows_the_token() {
        let i = Issued {
            token: "rt_secret".to_owned(),
            token_hash: "h".to_owned(),
            expires_at: 1,
        };
        assert!(!format!("{i:?}").contains("rt_secret"));
    }
}
