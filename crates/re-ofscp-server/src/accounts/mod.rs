//! OFSCP accounts on this provider (spec §4.1–§4.7).
//!
//! Accounts are created by admins, or by registration (§4.1.1) in the mode
//! the operator chose: by invitation (the default), open to anyone, or not
//! at all (docs/decisions/0004). A user proves their password
//! once per device ([`Accounts::login`]), receives a bootstrap token, and
//! registers a device key with it; every request after that is signed.

pub mod bootstrap;
pub mod guest_sweep;
pub mod guests;
pub mod invites;
pub mod keys;
pub mod limits;
pub mod password;
pub mod pending;
pub mod recovery;
pub mod recovery_email;
pub mod register;
pub mod routes;
pub mod store;

use std::sync::{Arc, PoisonError, RwLock};

use re_ofscp_types::auth::RegistrationMode;
use re_ofscp_types::{Authority, is_valid_handle};
use tokio::sync::Mutex;

use crate::person_name::{self, NameError};

pub use bootstrap::{BOOTSTRAP_TTL_SECS, BootstrapTokens, IssueError};
pub use guests::GuestBinding;
pub use invites::{InviteStore, InviteSummary, IssuedInvite, Revoked};
pub use keys::ProviderKeys;
pub use limits::{AuthLimits, Charge};
pub use password::{PasswordError, Passwords};
pub use pending::{Held, PENDING_LEASE_SECS, PendingAccount, Settlement};
pub use register::{InviteError, RegisterError};
pub use store::{AccountStore, AccountSummary, DeviceKey, StoreError, User};

use crate::db::Db;
use crate::ratelimit::FailureBackoff;
use crate::signing::KeyResolver;

/// Most active device keys one account may hold.
pub const MAX_DEVICE_KEYS: usize = 20;

/// Longest accepted `device_name`, in characters.
pub const MAX_DEVICE_NAME_CHARS: usize = 200;

/// Longest accepted display name, in characters.
pub const MAX_DISPLAY_NAME_CHARS: usize = 100;

/// Handles beginning with this are reserved for provider-minted guests
/// (§2.2.1, §4.8).
pub const GUEST_PREFIX: &str = "guest_";

/// A key was revoked (or all of an account's keys were). WebSocket
/// connections authenticated with it must close with `4003` (§4.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// The account.
    pub handle: String,
    /// The key, or `None` for every key of the account.
    pub key_id: Option<String>,
}

/// Told of every [`Revocation`], synchronously, as it is announced (the
/// WebSocket layer, which closes the connections it concerns).
pub trait RevocationListener: Send + Sync + std::fmt::Debug {
    /// `r` took effect: the key no longer verifies.
    fn revoked(&self, r: &Revocation);
}

/// Why an account could not be created.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CreateError {
    /// The handle does not match `^[a-z0-9_-]{3,32}$` (§2.2.1).
    #[error("handle must match ^[a-z0-9_-]{{3,32}}$")]
    InvalidHandle,
    /// The handle starts with `guest_` (§2.2.1).
    #[error("handles starting with guest_ are reserved")]
    ReservedHandle,
    /// The display name is empty or too long.
    #[error("display name must be 1 to {MAX_DISPLAY_NAME_CHARS} characters")]
    InvalidDisplayName,
    /// The display name holds a C0, DEL or C1 control character (§5.1.1).
    #[error("display name must not contain control characters")]
    DisplayNameControlChar,
    /// The password is too short or too long.
    #[error(transparent)]
    Password(#[from] PasswordError),
    /// The registration's `recoveryEmail` is not a plausible address.
    #[error(transparent)]
    RecoveryEmail(#[from] recovery_email::InvalidRecoveryEmail),
    /// The handle is taken, or storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Validate a handle for a new full account.
pub fn check_new_handle(handle: &str) -> Result<(), CreateError> {
    if !is_valid_handle(handle) {
        return Err(CreateError::InvalidHandle);
    }
    if handle.starts_with(GUEST_PREFIX) {
        return Err(CreateError::ReservedHandle);
    }
    Ok(())
}

/// Account services shared by the routes and the admin API.
#[derive(Debug)]
pub struct Accounts {
    /// This provider's authority.
    pub domain: Authority,
    /// Who may register (§4.1.1).
    pub registration: RegistrationMode,
    /// Storage.
    pub store: AccountStore,
    /// Account invites.
    pub invites: InviteStore,
    /// Recovery tokens (§4.1.3; docs/decisions/0033).
    pub resets: recovery::tokens::ResetStore,
    /// Password hashing.
    pub passwords: Passwords,
    /// Outstanding bootstrap tokens.
    pub tokens: BootstrapTokens,
    /// Key resolution (local accounts, then remote).
    pub keys: Arc<ProviderKeys>,
    /// Rate limits on the unauthenticated auth endpoints.
    pub limits: AuthLimits,
    /// Per-handle progressive lockout after failed logins.
    pub login_backoff: FailureBackoff,
    /// Serializes device-key registration, so the per-account key cap holds
    /// exactly (registration is rare).
    pub key_registration: Mutex<()>,
    listeners: RwLock<Vec<Arc<dyn RevocationListener>>>,
}

impl Accounts {
    /// Account services over `db` for `domain`, registering by
    /// `registration` and resolving remote actors' keys with `remote`.
    pub fn new(
        domain: Authority,
        registration: RegistrationMode,
        db: Arc<Db>,
        remote: Arc<dyn KeyResolver>,
    ) -> Self {
        let invites = InviteStore::new(db.clone());
        let resets = recovery::tokens::ResetStore::new(db.clone());
        let store = AccountStore::new(db);
        let keys = Arc::new(ProviderKeys::new(domain.clone(), store.clone(), remote));
        Self {
            domain,
            registration,
            store,
            invites,
            resets,
            passwords: Passwords::new(4),
            tokens: BootstrapTokens::new(100_000),
            keys,
            limits: AuthLimits::default(),
            // 5 free failures, then 60 s doubling to 1 h.
            login_backoff: FailureBackoff::new(5, 60, 3600, 100_000),
            key_registration: Mutex::new(()),
            listeners: RwLock::new(Vec::new()),
        }
    }

    /// Create an active account for an admin (registration is
    /// [`Self::register`]).
    pub async fn create_account(
        &self,
        handle: &str,
        display_name: &str,
        password: &str,
        now: i64,
    ) -> Result<User, CreateError> {
        check_new_handle(handle)?;
        let display_name = person_name::display_name(display_name, MAX_DISPLAY_NAME_CHARS)
            .map_err(|e| match e {
                NameError::Length => CreateError::InvalidDisplayName,
                NameError::ControlChar => CreateError::DisplayNameControlChar,
            })?;
        let hash = self.passwords.hash(password).await?;
        Ok(self
            .store
            .create_user(handle, display_name, &hash, None, now)
            .await?)
    }

    /// Disable an account: it can no longer log in, its keys stop
    /// verifying, outstanding bootstrap tokens die, and its keys are revoked.
    ///
    /// The status change is what takes effect (logins and key lookups check
    /// it), so once it is stored the in-process effects run unconditionally,
    /// before the fallible bulk revocation: a failure there leaves the keys
    /// marked active but unusable, and calling this again finishes the job.
    pub async fn disable_account(&self, user: &User, now: i64) -> Result<(), StoreError> {
        self.store.set_status(user, store::status::DISABLED).await?;
        self.tokens.revoke_handle(&user.handle);
        self.keys.invalidate(&user.handle);
        self.announce(Revocation {
            handle: user.handle.clone(),
            key_id: None,
        });
        self.store.revoke_all_keys(&user.handle, now).await?;
        // A recovery token for it is dead already (confirm wants an active
        // account); spending it keeps it dead whatever happens later.
        self.resets.invalidate(&user.handle, now).await?;
        Ok(())
    }

    /// The account `handle`'s password was just reset (§4.1.3): its new
    /// hash and credential stamp are stored, and that one write already
    /// killed every device key and bootstrap token issued under the old
    /// stamp (docs/decisions/0033). This makes the rest of the process and
    /// the stored rows agree: in memory, unconditionally, the bootstrap
    /// tokens go, cached keys are dropped, live connections are told
    /// (§4.7.1) and the login backoff is cleared (the person has just
    /// proved they hold the mailbox); then every key row is marked
    /// revoked. A failure of that last write is logged, not returned: the
    /// keys verify nowhere already, and the next login marks them
    /// ([`AccountStore::revoke_stale_keys`]).
    pub async fn password_was_reset(&self, handle: &str, now: i64) {
        self.tokens.revoke_handle(handle);
        self.login_backoff.succeed(handle);
        self.keys.invalidate(handle);
        self.announce(Revocation {
            handle: handle.to_owned(),
            key_id: None,
        });
        if let Err(e) = self.store.revoke_all_keys(handle, now).await {
            tracing::error!(
                error = %e,
                "marking device keys revoked after a password reset failed; \
                 they no longer verify, and the next login marks them"
            );
        }
    }

    /// Tell `listener` of every revocation from now on (§4.7.1).
    pub fn on_revocation(&self, listener: Arc<dyn RevocationListener>) {
        self.listeners
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(listener);
    }

    /// Announce `r` once it has taken effect (the key no longer resolves).
    fn announce(&self, r: Revocation) {
        let listeners = self
            .listeners
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        for l in listeners.iter() {
            l.revoked(&r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_handles_follow_the_grammar_and_avoid_the_guest_prefix() {
        assert_eq!(check_new_handle("alice"), Ok(()));
        assert_eq!(check_new_handle("Alice"), Err(CreateError::InvalidHandle));
        assert_eq!(check_new_handle("al"), Err(CreateError::InvalidHandle));
        assert_eq!(
            check_new_handle("guest_bob"),
            Err(CreateError::ReservedHandle)
        );
        assert_eq!(check_new_handle("guestbob"), Ok(()));
    }
}
