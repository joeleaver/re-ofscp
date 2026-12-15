//! Accounts and device keys in rhypedb (`User`, `DeviceKey` in
//! `schema.rhype`). Every query goes through [`Ql`].
//!
//! A `User` row with `pending: true` is a registration in flight
//! ([`super::pending`], docs/decisions/0012). It is not an account: every
//! read here that returns a [`User`] skips it, and the admin listings show
//! it with the status [`status::PENDING`].

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde::Deserialize;

use super::Disabled;
use super::guests::{GuestBinding, GuestFields};
use super::pending::Resolution;
use ofscp_core::wire::Timestamp;

use crate::db::{Db, DbError, Ql};

/// Attempts at an account create aborted by a concurrent one
/// (`Contended`), or freed by discarding a pending registration.
pub(super) const CREATE_PASSES: usize = 6;

/// Account status values stored in `User.status`.
pub mod status {
    /// Can log in; keys verify.
    pub const ACTIVE: &str = "active";
    /// Cannot log in; keys do not verify.
    pub const DISABLED: &str = "disabled";
    /// Shown by the admin listings for a registration in flight (a row
    /// with `pending: true`); never stored in `User.status`.
    pub const PENDING: &str = "pending";
    /// A guest being claimed or merged (§4.8.1; docs/decisions/0032): it
    /// can no longer log in or sign, and its records are being re-keyed.
    /// The account is deleted when the upgrade finishes, or set back to
    /// [`ACTIVE`] if the upgrade is refused before re-keying begins.
    pub const UPGRADING: &str = "upgrading";
    /// A guest whose upgrade has begun re-keying its records
    /// (docs/decisions/0040): refused whatever [`UPGRADING`] refuses, and
    /// also every write that stores the guest or writes into a
    /// conversation with it (`db::guest_guard`). Set together with the
    /// re-keying lease, which only one guest holds at a time (decision
    /// 0040, *Re-keying is serialized*); an upgrade whose pass fails steps
    /// back to [`UPGRADING`] with the lease, and otherwise the account is
    /// deleted when the upgrade finishes.
    pub const REKEYING: &str = "rekeying";

    /// Whether `status` is a guest's being upgraded, frozen
    /// ([`UPGRADING`]) or re-keying ([`REKEYING`]).
    pub fn is_upgrading(status: &str) -> bool {
        status == UPGRADING || status == REKEYING
    }
}

/// An account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// rhypedb object id.
    pub id: u64,
    /// The handle (§2.2.1).
    pub handle: String,
    /// Display name.
    pub display_name: String,
    /// Argon2id PHC string.
    pub password_hash: String,
    /// [`status::ACTIVE`], [`status::DISABLED`] or, for a guest being
    /// upgraded, [`status::UPGRADING`] or [`status::REKEYING`].
    pub status: String,
    /// Set for a guest account (§4.8): its binding and expiry.
    pub guest: Option<GuestBinding>,
    /// The credential stamp (empty until the first password reset): a key
    /// or bootstrap token is good only while it matches
    /// (docs/decisions/0033).
    pub credential_stamp: String,
}

impl User {
    /// Whether the account may sign. A guest past its `expiresAt` still
    /// may until the sweeper revokes it (§4.8; docs/decisions/0031): see
    /// [`User::is_current`] for the stricter test.
    pub fn is_active(&self) -> bool {
        self.status == status::ACTIVE
    }

    /// Whether the account is active and, if a guest, not past its
    /// `expiresAt` at `now` (§10.3: such a guest is not an active account,
    /// whether or not it has been revoked yet).
    pub fn is_current(&self, now: i64) -> bool {
        self.is_active() && self.guest.as_ref().is_none_or(|g| !g.expired(now))
    }

    /// Whether this is a guest account (§4.8).
    pub fn is_guest(&self) -> bool {
        self.guest.is_some()
    }

    /// Whether `key` was registered under this account's current
    /// credential stamp, so a password reset since has not killed it.
    pub fn owns_current(&self, key: &DeviceKey) -> bool {
        key.handle == self.handle && key.credential_stamp == self.credential_stamp
    }
}

/// A device key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKey {
    /// Key id (`dk_…`).
    pub key_id: String,
    /// Owner's handle.
    pub handle: String,
    /// Base64 Ed25519 public key.
    pub public_key: String,
    /// `"Ed25519"`.
    pub algorithm: String,
    /// Device description.
    pub device_name: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// The account's credential stamp when the key was registered.
    pub credential_stamp: String,
}

/// An account-store failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The handle is already registered.
    #[error("handle already taken")]
    HandleTaken,
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// Accounts read per query by [`AccountStore::active_accounts`].
const ACCOUNT_SCAN_PAGE: usize = 500;

#[derive(Deserialize)]
struct UserRow {
    handle: String,
    display_name: String,
    password_hash: String,
    status: String,
    // Absent on accounts made by admins or before registrations were
    // pending first.
    #[serde(default)]
    pending: Option<bool>,
    #[serde(flatten)]
    guest: GuestFields,
    // Absent until the account's first password reset.
    #[serde(default)]
    credential_stamp: String,
}

impl UserRow {
    /// Whether the row is an active account, not a pending registration:
    /// what [`User::is_active`] answers of [`Self::into_user`].
    fn is_active_account(&self) -> bool {
        self.pending != Some(true) && self.status == status::ACTIVE
    }

    fn into_user(self, id: u64) -> Option<User> {
        (self.pending != Some(true)).then_some(User {
            id,
            handle: self.handle,
            display_name: self.display_name,
            password_hash: self.password_hash,
            status: self.status,
            guest: self.guest.binding(),
            credential_stamp: self.credential_stamp,
        })
    }
}

#[derive(Deserialize)]
struct RecoveryRow {
    #[serde(default)]
    pending: Option<bool>,
    // Absent on accounts made without one, and before the field existed.
    #[serde(default)]
    recovery_email: Option<String>,
}

/// `q`, a `User.create({ …` in progress, with `recovery_email` when given
/// (validated by the caller, `recovery_email.rs`).
pub(super) fn with_recovery_email(q: Ql, recovery_email: Option<&str>) -> Ql {
    match recovery_email {
        Some(e) => q.raw(", recovery_email: ").str(e),
        None => q,
    }
}

#[derive(Deserialize)]
struct SummaryRow {
    handle: String,
    display_name: String,
    status: String,
    created_at: String,
    #[serde(default)]
    pending: Option<bool>,
    #[serde(flatten)]
    guest: GuestFields,
}

impl From<SummaryRow> for AccountSummary {
    fn from(r: SummaryRow) -> Self {
        Self {
            guest: r.guest.binding(),
            handle: r.handle,
            display_name: r.display_name,
            status: if r.pending == Some(true) {
                status::PENDING.to_owned()
            } else {
                r.status
            },
            created_at: r.created_at,
        }
    }
}

/// An account as the admin API lists it (no password hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSummary {
    /// The handle.
    pub handle: String,
    /// Display name.
    pub display_name: String,
    /// [`status::ACTIVE`] or [`status::DISABLED`], or [`status::PENDING`]
    /// for a registration in flight (not an account yet).
    pub status: String,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// Set for a guest account (§4.8).
    pub guest: Option<GuestBinding>,
}

#[derive(Deserialize)]
struct KeyRow {
    key_id: String,
    handle: String,
    public_key: String,
    algorithm: String,
    device_name: String,
    created_at: Timestamp,
    // Absent on keys registered before the field existed.
    #[serde(default)]
    credential_stamp: String,
}

impl From<KeyRow> for DeviceKey {
    fn from(r: KeyRow) -> Self {
        Self {
            key_id: r.key_id,
            handle: r.handle,
            public_key: r.public_key,
            algorithm: r.algorithm,
            device_name: r.device_name,
            created_at: r.created_at,
            credential_stamp: r.credential_stamp,
        }
    }
}

/// A fresh key id: `dk_` + 128 random bits, base64url (a valid local id,
/// §2.2).
fn new_key_id() -> Result<String, DbError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| DbError::Query(format!("random source: {e}")))?;
    Ok(format!("dk_{}", B64URL.encode(bytes)))
}

/// A fresh credential stamp: 128 random bits, base64url.
fn new_credential_stamp() -> Result<String, DbError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| DbError::Query(format!("random source: {e}")))?;
    Ok(B64URL.encode(bytes))
}

/// Account and device-key storage.
#[derive(Debug, Clone)]
pub struct AccountStore {
    pub(super) db: Arc<Db>,
}

impl AccountStore {
    /// A store over `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// Create an active account: an admin's, or an open registration's
    /// (§4.1.1), which holds only this one object and so needs no pending
    /// row. The caller has validated the handle and the recovery address
    /// and hashed the password.
    ///
    /// A pending registration holding the handle makes it taken, unless it
    /// is stale or settled discarded, when it is discarded and the create
    /// retried ([`AccountStore::resolve_taken`]).
    pub async fn create_user(
        &self,
        handle: &str,
        display_name: &str,
        password_hash: &str,
        recovery_email: Option<&str>,
        now: i64,
    ) -> Result<User, StoreError> {
        let q = Ql::new("User.create({ handle: ")
            .str(handle)
            .raw(", display_name: ")
            .str(display_name)
            .raw(", password_hash: ")
            .str(password_hash)
            .raw(", status: ")
            .str(status::ACTIVE)
            .raw(", created_at: ")
            .unix_seconds(now);
        let q = with_recovery_email(q, recovery_email).raw(" })");
        // A create racing another of the same handle can abort with
        // `Contended`, which wrote nothing; a retry then succeeds or meets
        // the winner's `Conflict` (docs/decisions/0012).
        for _ in 0..CREATE_PASSES {
            match self.db.write_one::<UserRow>(&q).await {
                Ok(row) => {
                    let id = row.id;
                    return row.data.into_user(id).ok_or_else(|| {
                        DbError::Decode("a created account reads pending".to_owned()).into()
                    });
                }
                Err(DbError::Conflict(_)) => {
                    // With no invite, nothing is joinable: taken.
                    match self.resolve_taken(handle, None, now).await? {
                        Resolution::Free => {}
                        Resolution::Taken | Resolution::Joinable(..) => {
                            return Err(StoreError::HandleTaken);
                        }
                    }
                }
                Err(DbError::Contended(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(DbError::Contended("account create stayed contended".to_owned()).into())
    }

    /// The account with `handle`, if any. A pending registration is not
    /// one: `None`.
    pub async fn find_user(&self, handle: &str) -> Result<Option<User>, StoreError> {
        let q = Ql::new("User.filter(.handle == ").str(handle).raw(")");
        let rows = self.db.fetch::<UserRow>(&q).await?;
        Ok(rows.into_iter().next().and_then(|r| r.data.into_user(r.id)))
    }

    /// The recovery address the account `handle` registered with (§4.1.3),
    /// if it gave one. A pending registration is not an account: `None`.
    pub async fn recovery_email(&self, handle: &str) -> Result<Option<String>, StoreError> {
        let q = Ql::new("User.filter(.handle == ").str(handle).raw(")");
        let rows = self.db.fetch::<RecoveryRow>(&q).await?;
        Ok(rows
            .into_iter()
            .next()
            .filter(|r| r.data.pending != Some(true))
            .and_then(|r| r.data.recovery_email)
            .filter(|e| !e.is_empty()))
    }

    /// Those of `handles` that name an active account (not disabled, not a
    /// pending registration), in batched point lookups by the `@unique`
    /// handle.
    pub async fn active_handles(&self, handles: &[String]) -> Result<BTreeSet<String>, StoreError> {
        let rows: Vec<UserRow> =
            crate::db::lookup::lookup(&self.db, "User.filter(", ".handle == ", handles).await?;
        Ok(rows
            .into_iter()
            .filter(UserRow::is_active_account)
            .map(|r| r.handle)
            .collect())
    }

    /// Every active account (not disabled, not a pending registration),
    /// as its handle and whether it is a guest, in no particular order:
    /// what a direct conversation's participants are derived over (§7.4
    /// *Sending*; docs/decisions/0036).
    pub async fn active_accounts(&self) -> Result<Vec<(String, bool)>, StoreError> {
        let rows = crate::db::key_range::read_all(
            ACCOUNT_SCAN_PAGE,
            |r: &UserRow| r.handle.as_str(),
            |after, through, limit| async move {
                let q = Ql::new("User.filter(.handle > ").str(&after);
                let q = match through {
                    Some(t) => q.raw(" && .handle <= ").str(&t),
                    None => q,
                };
                let q = q.raw(").limit(").uint(limit).raw(")");
                Ok(self
                    .db
                    .fetch::<UserRow>(&q)
                    .await?
                    .into_iter()
                    .map(|r| r.data)
                    .collect())
            },
        )
        .await?;
        Ok(rows
            .into_iter()
            .filter(UserRow::is_active_account)
            .map(|r| {
                let guest = r.guest.binding().is_some();
                (r.handle, guest)
            })
            .collect())
    }

    /// Up to `limit` accounts whose handle contains `contains` (every
    /// account when `None`), in no particular order. Pending registrations
    /// are included, marked [`status::PENDING`].
    pub async fn search(
        &self,
        contains: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AccountSummary>, StoreError> {
        let q = match contains {
            Some(c) => Ql::new("User.filter(.handle.contains(")
                .str(c)
                .raw(")).limit("),
            None => Ql::new("User.limit("),
        };
        let q = q.uint(limit as u64).raw(")");
        Ok(self
            .db
            .fetch::<SummaryRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.into())
            .collect())
    }

    /// The account with `handle`, without its password hash (a pending
    /// registration is marked [`status::PENDING`]).
    pub async fn summary(&self, handle: &str) -> Result<Option<AccountSummary>, StoreError> {
        let q = Ql::new("User.filter(.handle == ").str(handle).raw(")");
        Ok(self
            .db
            .fetch::<SummaryRow>(&q)
            .await?
            .into_iter()
            .next()
            .map(|r| r.data.into()))
    }

    /// Disable an account (or confirm it disabled). While it is a guest
    /// being upgraded ([`status::UPGRADING`] or [`status::REKEYING`])
    /// nothing changes: the upgrade decides what becomes of it, and a
    /// disable must not be lost under it (docs/decisions/0032, *Expired
    /// guests may upgrade*).
    pub async fn disable(&self, user: &User) -> Result<Disabled, StoreError> {
        let q = Ql::new("User.filter(.handle == ")
            .str(&user.handle)
            .raw(" && .status != ")
            .str(status::UPGRADING)
            .raw(" && .status != ")
            .str(status::REKEYING)
            .raw(").update({ status: ")
            .str(status::DISABLED)
            .raw(" })");
        if !self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty()
        {
            return Ok(Disabled::Done);
        }
        // Nothing matched: the row is frozen, or gone (deleted, or a guest
        // whose upgrade finished, meanwhile).
        Ok(match self.find_user(&user.handle).await? {
            Some(_) => Disabled::Upgrading,
            None => Disabled::Gone,
        })
    }

    /// Replace the password hash of the active account `handle` (a
    /// recovery, §4.1.3) and give it a fresh credential stamp, in one write
    /// guarded on its status. That write alone kills every device key and
    /// bootstrap token issued under the old stamp (docs/decisions/0033).
    /// `false` if no active account has that handle (gone, pending or
    /// disabled).
    pub async fn set_password(
        &self,
        handle: &str,
        password_hash: &str,
    ) -> Result<bool, StoreError> {
        let stamp = new_credential_stamp()?;
        let q = Ql::new("User.filter(.handle == ")
            .str(handle)
            .raw(" && .status == ")
            .str(status::ACTIVE)
            .raw(").update({ password_hash: ")
            .str(password_hash)
            .raw(", credential_stamp: ")
            .str(&stamp)
            .raw(" })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Register a key for `user`, under `user.credential_stamp` (which the
    /// caller has checked is the stamp its authorization was issued under).
    /// Returns the new key.
    pub async fn add_device_key(
        &self,
        user: &User,
        public_key: &str,
        algorithm: &str,
        device_name: &str,
        now: i64,
    ) -> Result<DeviceKey, StoreError> {
        // A random 128-bit id colliding is astronomically unlikely; the
        // @unique constraint makes it harmless, and one retry covers it.
        for _ in 0..2 {
            let key_id = new_key_id()?;
            let mut q = Ql::new("DeviceKey.create({ key_id: ")
                .str(&key_id)
                .raw(", handle: ")
                .actor(&user.handle)
                .raw(", public_key: ")
                .str(public_key)
                .raw(", algorithm: ")
                .str(algorithm)
                .raw(", device_name: ")
                .str(device_name)
                .raw(", created_at: ")
                .unix_seconds(now);
            // The empty stamp (an account never reset) is left absent,
            // which reads the same, so a key row is written exactly as
            // before the field existed until the account's first reset.
            if !user.credential_stamp.is_empty() {
                q = q.raw(", credential_stamp: ").str(&user.credential_stamp);
            }
            let q = q.raw(", revoked: false })");
            match self.db.write_one::<KeyRow>(&q).await {
                Ok(row) => return Ok(row.data.into()),
                Err(DbError::Conflict(_)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(DbError::Query("could not allocate a unique key id".to_owned()).into())
    }

    /// `user`'s active keys, oldest first: not revoked, and registered
    /// under its current credential stamp ([`User::owns_current`]).
    pub async fn active_keys(&self, user: &User) -> Result<Vec<DeviceKey>, StoreError> {
        let mut keys: Vec<DeviceKey> = self
            .unrevoked_keys(&user.handle)
            .await?
            .into_iter()
            .filter(|k| user.owns_current(k))
            .collect();
        keys.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.key_id.cmp(&b.key_id))
        });
        Ok(keys)
    }

    /// `handle`'s keys not marked revoked, including any a password reset
    /// killed but did not get to mark (see [`Self::revoke_stale_keys`]).
    async fn unrevoked_keys(&self, handle: &str) -> Result<Vec<DeviceKey>, StoreError> {
        let q = Ql::new("DeviceKey.filter(.handle == ")
            .str(handle)
            .raw(" && .revoked == false)");
        Ok(self
            .db
            .fetch::<KeyRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.into())
            .collect())
    }

    /// `user`'s active key `key_id`, if any (as [`Self::active_keys`]).
    pub async fn active_key(
        &self,
        user: &User,
        key_id: &str,
    ) -> Result<Option<DeviceKey>, StoreError> {
        let q = Ql::new("DeviceKey.filter(.key_id == ")
            .str(key_id)
            .raw(" && .handle == ")
            .str(&user.handle)
            .raw(" && .revoked == false)");
        Ok(self
            .db
            .fetch::<KeyRow>(&q)
            .await?
            .into_iter()
            .map(|r| DeviceKey::from(r.data))
            .find(|k| user.owns_current(k)))
    }

    /// Mark revoked every key of `handle` that a password reset killed
    /// (its stamp is not the account's) but left unmarked, because the
    /// reset failed or the process stopped after storing the new password
    /// (docs/decisions/0033). Such keys already verify nowhere; this only
    /// makes the rows say so. The account is read here, after its keys, so
    /// the stamp compared against is never older than the keys: a caller's
    /// earlier read could predate a reset and take the new keys for stale
    /// ones. Returns the key ids it marked.
    pub async fn revoke_stale_keys(
        &self,
        handle: &str,
        now: i64,
    ) -> Result<Vec<String>, StoreError> {
        let keys = self.unrevoked_keys(handle).await?;
        let Some(user) = self.find_user(handle).await? else {
            return Ok(Vec::new());
        };
        let mut marked = Vec::new();
        for key in keys {
            if !user.owns_current(&key) && self.revoke_key(handle, &key.key_id, now).await? {
                marked.push(key.key_id);
            }
        }
        Ok(marked)
    }

    /// Revoke `handle`'s active key `key_id` in one conditional update.
    /// `false` if no such active key belongs to `handle`.
    ///
    /// The `revoked == false` guard is compare-and-set per object since
    /// rhypedb #59 (decision 0012), so exactly one of two racing
    /// revocations writes and reports `true`. It would not matter if both
    /// did: revoking is idempotent and one-way (nothing sets `revoked`
    /// back), so the key ends revoked either way.
    pub async fn revoke_key(
        &self,
        handle: &str,
        key_id: &str,
        now: i64,
    ) -> Result<bool, StoreError> {
        let q = Ql::new("DeviceKey.filter(.key_id == ")
            .str(key_id)
            .raw(" && .handle == ")
            .str(handle)
            .raw(" && .revoked == false).update({ revoked: true, revoked_at: ")
            .unix_seconds(now)
            .raw(" })");
        Ok(!self.db.write_rows(&q).await?.into_objects().is_empty())
    }

    /// Revoke every active key of `handle` (account disabled, password
    /// reset). Returns the revoked key ids. Idempotent like
    /// [`AccountStore::revoke_key`], so its guard needs no serializing.
    pub async fn revoke_all_keys(&self, handle: &str, now: i64) -> Result<Vec<String>, StoreError> {
        let q = Ql::new("DeviceKey.filter(.handle == ")
            .str(handle)
            .raw(" && .revoked == false).update({ revoked: true, revoked_at: ")
            .unix_seconds(now)
            .raw(" })");
        self.db
            .write_rows(&q)
            .await?
            .into_objects()
            .iter()
            .map(|o| {
                rhypedb_client::Row::<KeyIdRow>::from_object(o)
                    .map(|r| r.data.key_id)
                    .map_err(|e| StoreError::Db(DbError::Decode(e.to_string())))
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct KeyIdRow {
    key_id: String,
}
