//! Recovery tokens (spec §4.1.3, lost-conn/ofscp#71; docs/decisions/0033).
//!
//! A token is `rt_` + 256 random bits, base64url. Only its SHA-256 is
//! stored, in the account's one `PasswordReset` row (`schema.rhype`):
//! `handle` is `@unique`, so issuing a token for an account that has one
//! overwrites it, and an older token stops matching at once. A token is
//! spent by one guarded update (`used == false` and unexpired), which is
//! compare-and-set per object (rhypedb #59, decision 0012): of two
//! requests spending the same token, exactly one wins, and an issue
//! landing first makes the spend miss.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::db::{Db, DbError, Ql};

/// Prefix of every recovery token.
pub const PREFIX: &str = "rt_";

/// Longest string considered as a token (ours are 46 characters); longer
/// ones are refused before hashing.
pub const MAX_TOKEN_LEN: usize = 128;

/// Lifetime of a mailed token: 30 minutes (§4.1.3: SHOULD be under an
/// hour).
pub const MAIL_TTL_SECS: i64 = 30 * 60;

/// Lifetime of a token an admin issues for a user without mail: one hour,
/// the most §4.1.3 recommends; the admin hands it over at once.
pub const ADMIN_TTL_SECS: i64 = 60 * 60;

/// Attempts at an issue that keeps meeting a concurrent one.
const ISSUE_PASSES: usize = 6;

/// Who asked for a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// `POST /api/auth/recover`, mailed to the recovery address.
    Mail,
    /// An admin (`POST /api/admin/accounts/{handle}/password-reset`).
    Admin,
}

impl Origin {
    /// The stored value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mail => "mail",
            Self::Admin => "admin",
        }
    }

    /// The token's lifetime.
    pub fn ttl_secs(self) -> i64 {
        match self {
            Self::Mail => MAIL_TTL_SECS,
            Self::Admin => ADMIN_TTL_SECS,
        }
    }
}

/// A fresh token: `rt_` + 256 random bits, base64url.
pub fn new_token() -> Result<String, DbError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| DbError::Query(format!("random source: {e}")))?;
    Ok(format!("{PREFIX}{}", B64URL.encode(bytes)))
}

/// The stored form of `token` (lowercase hex SHA-256), or `None` if it
/// cannot be one of ours.
pub fn token_hash(token: &str) -> Option<String> {
    if !token.starts_with(PREFIX) || token.len() > MAX_TOKEN_LEN {
        return None;
    }
    Some(
        Sha256::digest(token.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// A token just issued. `Debug` never prints the token.
#[derive(Clone, PartialEq, Eq)]
pub struct Issued {
    /// The token, to mail or show once.
    pub token: String,
    /// When it expires (unix seconds).
    pub expires_at: i64,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Deserialize)]
struct HandleRow {
    handle: String,
}

/// The `PasswordReset` rows.
#[derive(Debug, Clone)]
pub struct ResetStore {
    db: Arc<Db>,
}

impl ResetStore {
    /// A store over `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// Issue a token for `handle` at `now`, replacing any earlier one
    /// (used or not). `issued_by` is the admin, for [`Origin::Admin`].
    pub async fn issue(
        &self,
        handle: &str,
        origin: Origin,
        issued_by: &str,
        now: i64,
    ) -> Result<Issued, DbError> {
        let token = new_token()?;
        let hash = token_hash(&token)
            .ok_or_else(|| DbError::Decode("a fresh token did not hash".to_owned()))?;
        let expires_at = now + origin.ttl_secs();
        let fields = |q: Ql| {
            q.raw("token_hash: ")
                .str(&hash)
                .raw(", origin: ")
                .str(origin.as_str())
                .raw(", issued_by: ")
                .str(issued_by)
                .raw(", issued_at: ")
                .unix_seconds(now)
                .raw(", expires_at: ")
                .unix_seconds(expires_at)
                .raw(", used: false")
        };
        let create = fields(
            Ql::new("PasswordReset.create({ handle: ")
                .str(handle)
                .raw(", "),
        )
        .raw(" })");
        let replace = fields(
            Ql::new("PasswordReset.filter(.handle == ")
                .str(handle)
                .raw(").update({ "),
        )
        .raw(" })");
        for _ in 0..ISSUE_PASSES {
            match self.db.write_one_object(&create).await {
                Ok(_) => return Ok(Issued { token, expires_at }),
                // The account has a row: overwrite it. A row is never
                // deleted, so the update finds it.
                Err(DbError::Conflict(_)) => {
                    let wrote = self.db.write_one_object(&replace).await?;
                    if !wrote.into_objects().is_empty() {
                        return Ok(Issued { token, expires_at });
                    }
                }
                Err(DbError::Contended(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(DbError::Contended(
            "recovery token issue stayed contended".to_owned(),
        ))
    }

    /// The account an unused, unexpired token with `hash` is for, without
    /// spending it.
    pub async fn peek(&self, hash: &str, now: i64) -> Result<Option<String>, DbError> {
        let q = usable(Ql::new("PasswordReset.filter(.token_hash == "), hash, now).raw(")");
        Ok(self
            .db
            .fetch::<HandleRow>(&q)
            .await?
            .into_iter()
            .next()
            .map(|r| r.data.handle))
    }

    /// Spend the token with `hash` if it is unused and unexpired at `now`:
    /// the account it was for, or `None` if it was not usable (or another
    /// request spent it first).
    pub async fn consume(&self, hash: &str, now: i64) -> Result<Option<String>, DbError> {
        let q = usable(Ql::new("PasswordReset.filter(.token_hash == "), hash, now)
            .raw(").update({ used: true, used_at: ")
            .unix_seconds(now)
            .raw(" })");
        Ok(self
            .db
            .write_one_object_as::<HandleRow>(&q)
            .await?
            .into_iter()
            .next()
            .map(|r| r.data.handle))
    }

    /// Spend whatever token `handle` holds (its password changed some
    /// other way, or it was disabled).
    pub async fn invalidate(&self, handle: &str, now: i64) -> Result<(), DbError> {
        let q = Ql::new("PasswordReset.filter(.handle == ")
            .str(handle)
            .raw(" && .used == false).update({ used: true, used_at: ")
            .unix_seconds(now)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}

/// `q`, a filter on `.token_hash == ` in progress, narrowed to an unused
/// token unexpired at `now`.
fn usable(q: Ql, hash: &str, now: i64) -> Ql {
    q.str(hash)
        .raw(" && .used == false && .expires_at > ")
        .unix_seconds(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_prefixed_long_and_distinct() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert!(a.starts_with(PREFIX));
        // 32 bytes of base64url without padding.
        assert_eq!(a.len(), PREFIX.len() + 43);
        assert!(
            a[PREFIX.len()..]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        assert_ne!(a, b);
    }

    #[test]
    fn only_our_tokens_hash() {
        let t = new_token().unwrap();
        let h = token_hash(&t).unwrap();
        assert_eq!(h.len(), 64);
        assert!(
            h.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(token_hash(&t), Some(h.clone()), "stable");
        assert_ne!(token_hash(&new_token().unwrap()), Some(h));
        assert_eq!(token_hash("bt_abc"), None, "a bootstrap token");
        assert_eq!(token_hash("ai_abc"), None, "an invite");
        assert_eq!(token_hash(""), None);
        let long = format!("{PREFIX}{}", "a".repeat(MAX_TOKEN_LEN));
        assert_eq!(token_hash(&long), None);
    }

    #[test]
    fn lifetimes_stay_within_the_recommended_hour() {
        assert_eq!(Origin::Mail.ttl_secs(), 1800);
        assert_eq!(Origin::Admin.ttl_secs(), 3600);
        assert!(Origin::Mail.ttl_secs() <= 3600 && Origin::Admin.ttl_secs() <= 3600);
        assert_eq!(Origin::Mail.as_str(), "mail");
        assert_eq!(Origin::Admin.as_str(), "admin");
    }

    #[test]
    fn issued_tokens_are_never_printed() {
        let issued = Issued {
            token: "rt_secret".to_owned(),
            expires_at: 1,
        };
        assert!(!format!("{issued:?}").contains("rt_secret"));
    }

    #[test]
    fn spending_is_one_guarded_update() {
        let q = usable(Ql::new("PasswordReset.filter(.token_hash == "), "ab", 1_000).raw(")");
        let text = q.as_str();
        assert!(text.contains(".used == false"), "{text}");
        assert!(text.contains(".expires_at > "), "{text}");
    }
}
