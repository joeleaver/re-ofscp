//! Revoking an account's credentials: a password reset (§4.1.3), disabling
//! an account, and announcing revocations to live connections (§4.7.1).
//!
//! Each of these changes takes effect by one stored write (the commit
//! point): the account's new credential stamp, or its disabled status.
//! Everything else follows from that row (docs/decisions/0033):
//!
//! * In this process, right after the write, the account's bootstrap
//!   tokens and cached keys are dropped and live connections are told.
//!   The write and these steps run in a task of their own
//!   ([`detached`]), so a caller that is cancelled (a disconnected HTTP
//!   client) cannot stop them between the two. They also run when the
//!   write answers with an error, since an error can follow a write that
//!   landed (an answer lost after the commit).
//! * Without relying on any of that (a crash, another process over the
//!   same database, a write that lands after its error was answered),
//!   every local key is re-read from the store at least every
//!   [`super::keys::LOCAL_KEY_TTL_SECS`]: the key cache keeps an entry no
//!   longer, and a WebSocket connection holds a local key for no longer
//!   before re-confirming it (`ws::lease`).

use std::future::Future;
use std::sync::{Arc, PoisonError};

use super::store::{StoreError, User};
use super::{Accounts, Disabled};
use crate::db::DbError;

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

/// Run `work` in a task of its own and wait for it. Dropping the returned
/// future leaves `work` running to the end: what it does after a commit
/// point can't be skipped by cancelling its caller.
async fn detached<T: Send + 'static>(
    work: impl Future<Output = Result<T, StoreError>> + Send + 'static,
) -> Result<T, StoreError> {
    match tokio::spawn(work).await {
        Ok(r) => r,
        Err(join) => Err(StoreError::Db(DbError::Unavailable(format!(
            "credential revocation task failed: {join}"
        )))),
    }
}

impl Accounts {
    /// Store `password_hash` as the active account `handle`'s password
    /// with a fresh credential stamp (a recovery, §4.1.3), then revoke its
    /// credentials in this process. `false` if no active account has that
    /// handle: nothing changed.
    ///
    /// The write is the commit point (docs/decisions/0033). It and the
    /// in-process revocation run detached from the caller, and the
    /// revocation runs after an error as after success: an error does not
    /// prove the write had no effect.
    pub async fn reset_password(
        self: &Arc<Self>,
        handle: &str,
        password_hash: String,
        now: i64,
    ) -> Result<bool, StoreError> {
        let this = self.clone();
        let handle = handle.to_owned();
        detached(async move {
            let stored = this.store.set_password(&handle, &password_hash).await;
            // `Ok(false)`: the guarded write matched nothing, so nothing
            // changed (the account was disabled meanwhile, and its own
            // revocation covers it).
            if !matches!(stored, Ok(false)) {
                this.password_was_reset(&handle, now).await;
            }
            stored
        })
        .await
    }

    /// Disable an account: it can no longer log in, its keys stop
    /// verifying, outstanding bootstrap tokens die, and its keys are revoked.
    ///
    /// The status change is the commit point (logins and key lookups check
    /// it). It and the in-process revocation run detached from the caller,
    /// the revocation whether or not the write answered with an error, and
    /// before the fallible bulk revocation: a failure there leaves the keys
    /// marked active but unusable, and calling this again finishes the job.
    ///
    /// A guest being claimed or merged (§4.8.1) is not disabled:
    /// [`Disabled::Upgrading`]. Its upgrade either finishes, and the account
    /// it became is the one to disable, or is refused, and the guest can be
    /// disabled again (docs/decisions/0032, *Revoked guests*). Nothing is
    /// revoked then, nor for [`Disabled::Gone`]. A write that answers with
    /// an error is treated as having landed, so the in-process revocation
    /// runs even if the account was in fact an upgrading guest: its status
    /// is unchanged, so its keys still verify; it loses only its
    /// outstanding bootstrap tokens and its live connections, which
    /// reconnect.
    pub async fn disable_account(
        self: &Arc<Self>,
        user: &User,
        now: i64,
    ) -> Result<Disabled, StoreError> {
        let this = self.clone();
        let user = user.clone();
        detached(async move {
            let stored = this.store.disable(&user).await;
            match stored {
                Ok(Disabled::Done) | Err(_) => {}
                Ok(other) => return Ok(other),
            }
            this.revoke_in_process(&user.handle);
            stored?;
            this.store.revoke_all_keys(&user.handle, now).await?;
            // A recovery token for it is dead already (confirm wants an
            // active account); spending it keeps it dead whatever happens
            // later.
            this.resets.invalidate(&user.handle, now).await?;
            Ok(Disabled::Done)
        })
        .await
    }

    /// The account `handle`'s password was just reset (§4.1.3), or may
    /// have been (the write's answer was an error): its new credential
    /// stamp already killed every device key and bootstrap token issued
    /// under the old one (docs/decisions/0033). This makes the process and
    /// the stored rows agree: in memory, the bootstrap tokens go, cached
    /// keys are dropped, live connections are told (§4.7.1) and the login
    /// backoff is cleared (the person has just proved they hold the
    /// mailbox); then every key row is marked revoked. A failure of that
    /// last write is logged, not returned: the keys verify nowhere
    /// already, and the next login marks them
    /// ([`super::AccountStore::revoke_stale_keys`]).
    async fn password_was_reset(&self, handle: &str, now: i64) {
        self.login_backoff.succeed(handle);
        self.revoke_in_process(handle);
        if let Err(e) = self.store.revoke_all_keys(handle, now).await {
            tracing::error!(
                error = %e,
                "marking device keys revoked after a password reset failed; \
                 they no longer verify, and the next login marks them"
            );
        }
    }

    /// Every credential of `handle` stopped verifying: drop its bootstrap
    /// tokens and cached keys, and close its live connections.
    pub(crate) fn revoke_in_process(&self, handle: &str) {
        self.tokens.revoke_handle(handle);
        self.keys.invalidate(handle);
        self.announce(Revocation {
            handle: handle.to_owned(),
            key_id: None,
        });
    }

    /// Tell `listener` of every revocation from now on (§4.7.1).
    pub fn on_revocation(&self, listener: Arc<dyn RevocationListener>) {
        self.listeners
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(listener);
    }

    /// Announce `r` once it has taken effect (the key no longer resolves).
    pub(crate) fn announce(&self, r: Revocation) {
        let listeners = self
            .listeners
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        for l in listeners.iter() {
            l.revoked(&r);
        }
    }
}
