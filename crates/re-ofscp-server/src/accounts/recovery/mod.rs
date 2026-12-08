//! Account recovery (spec §4.1.3, lost-conn/ofscp#71 for the wire shape;
//! docs/decisions/0033).
//!
//! * `POST /api/auth/recover` answers `202 {}` for every valid handle the
//!   moment the per-client budgets allow it, before anything about the
//!   account is read. The rest runs in a tracked task ([`Recovery::request`]):
//!   look the account up, charge the silent mail caps ([`limits`]), issue a
//!   token ([`tokens`]) and mail it ([`crate::mail`]). So neither the answer
//!   nor its timing depends on the account.
//! * `POST /api/auth/recover/confirm` ([`Recovery::confirm`]) checks the new
//!   password, then the token, hashes, spends the token, stores the hash,
//!   and revokes everything the old password could have led to
//!   ([`super::Accounts::reset_password`]).
//! * An admin can issue a token for an account without mail
//!   ([`Recovery::issue_for_admin`]); it is spent the same way.
//!
//! With no mail transport configured the request endpoint answers `503` (with no `Retry-After`)
//! and discovery does not advertise recovery; confirm still works, for
//! admin-issued tokens.

pub mod limits;
pub mod message;
pub mod routes;
pub mod tokens;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Semaphore;
use tokio_util::task::TaskTracker;

use self::limits::MailLimits;
use self::tokens::{Issued, Origin};
use super::password::check_length;
use super::{Accounts, PasswordError, StoreError, User};
use crate::db::DbError;
use crate::mail::MailSender;
use crate::signing::Clock;

/// Most recovery requests waiting for or doing their work at once. Past
/// it a request is answered `503`, whatever its handle.
pub const MAX_QUEUED: usize = 512;

/// Most recovery mails being sent at once.
pub const MAX_SENDING: usize = 8;

/// `Retry-After` when the queue is full (none when no transport is
/// configured: waiting will not help).
pub const RETRY_SECS: u64 = 60;

/// Why a request could not be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// No mail transport is configured.
    #[error("account recovery is not available: this provider has no mail transport configured")]
    Unconfigured,
    /// [`MAX_QUEUED`] requests are already in hand.
    #[error("too many recovery requests in progress; retry shortly")]
    Busy,
}

/// Why a reset could not be completed.
#[derive(Debug, thiserror::Error)]
pub enum ConfirmError {
    /// The new password breaks the rules, or hashing is saturated. The
    /// token was not spent.
    #[error(transparent)]
    Password(#[from] PasswordError),
    /// The token is unknown, expired, used, superseded, or for an account
    /// that is gone, disabled or a guest.
    #[error("the recovery token is not usable")]
    Invalid,
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<DbError> for ConfirmError {
    fn from(e: DbError) -> Self {
        Self::Store(StoreError::Db(e))
    }
}

/// Why an admin could not issue a token.
#[derive(Debug, thiserror::Error)]
pub enum AdminIssueError {
    /// No account has that handle.
    #[error("no such account")]
    NotFound,
    /// A guest has no password to reset (§4.8).
    #[error("guest accounts have no password to reset")]
    Guest,
    /// A disabled account cannot be recovered.
    #[error("the account is disabled")]
    Disabled,
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Account recovery.
pub struct Recovery {
    accounts: Arc<Accounts>,
    sender: Option<Arc<dyn MailSender>>,
    clock: Arc<dyn Clock>,
    limits: MailLimits,
    queued: Arc<Semaphore>,
    sending: Semaphore,
    tasks: TaskTracker,
    capped: AtomicU64,
}

impl std::fmt::Debug for Recovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recovery")
            .field("sender", &self.sender)
            .field("in_progress", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

impl Recovery {
    /// Recovery for `accounts`, mailing through `sender` (none: the
    /// request endpoint is off), reading the time from `clock`.
    pub fn new(
        accounts: Arc<Accounts>,
        sender: Option<Arc<dyn MailSender>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            accounts,
            sender,
            clock,
            limits: MailLimits::default(),
            queued: Arc::new(Semaphore::new(MAX_QUEUED)),
            sending: Semaphore::new(MAX_SENDING),
            tasks: TaskTracker::new(),
            capped: AtomicU64::new(0),
        }
    }

    /// Whether recovery mail can be sent (and so is advertised).
    pub fn enabled(&self) -> bool {
        self.sender.is_some()
    }

    /// Requests whose work is still running.
    pub fn unfinished(&self) -> usize {
        self.tasks.len()
    }

    /// Mails not sent because a cap refused them, since startup.
    pub fn capped(&self) -> u64 {
        self.capped.load(Ordering::Relaxed)
    }

    /// Resolves once every request taken so far has finished its work
    /// (requests may still be taken meanwhile, and are waited for too).
    pub async fn idle(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        self.tasks.reopen();
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// Take a request for `handle` (already checked to be a valid handle,
    /// and charged to its client): its work runs in a tracked task, and
    /// nothing about the account is read before this returns.
    pub fn request(self: &Arc<Self>, handle: String) -> Result<(), RequestError> {
        let Some(sender) = self.sender.clone() else {
            return Err(RequestError::Unconfigured);
        };
        let permit = self
            .queued
            .clone()
            .try_acquire_owned()
            .map_err(|_| RequestError::Busy)?;
        let this = self.clone();
        self.tasks.spawn(async move {
            let _permit = permit;
            this.work(&handle, sender.as_ref()).await;
        });
        Ok(())
    }

    /// The account `handle`, if it can be recovered by mail: an active
    /// full account with a recovery address. Storage failures are logged
    /// and count as "no".
    async fn mail_target(&self, handle: &str) -> Option<(User, String)> {
        let store = &self.accounts.store;
        let looked_up = async {
            let user = store.find_user(handle).await?;
            let user = user.filter(|u| u.is_active() && !u.is_guest());
            match user {
                Some(u) => Ok(store.recovery_email(handle).await?.map(|a| (u, a))),
                None => Ok::<_, StoreError>(None),
            }
        };
        looked_up.await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "recovery: looking up the account failed");
            None
        })
    }

    /// The work of one request. Logs name no account, address or token.
    async fn work(&self, handle: &str, sender: &dyn MailSender) {
        let Some((user, address)) = self.mail_target(handle).await else {
            return;
        };
        let now = self.now();
        if let Err(cap) = self.limits.charge(&user.handle, &address, now) {
            let total = self.capped.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::info!(
                cap = cap.as_str(),
                total,
                "recovery mail not sent: over a cap"
            );
            return;
        }
        let issued = match self
            .accounts
            .resets
            .issue(&user.handle, Origin::Mail, "", now)
            .await
        {
            Ok(issued) => issued,
            Err(e) => {
                tracing::error!(error = %e, "recovery: issuing a token failed");
                return;
            }
        };
        let mail =
            message::recovery_mail(&self.accounts.domain, &user.handle, &address, &issued.token);
        let Ok(_slot) = self.sending.acquire().await else {
            return;
        };
        match sender.send(&mail).await {
            Ok(()) => tracing::info!(transport = sender.transport(), "recovery mail sent"),
            Err(e) => tracing::warn!(
                transport = sender.transport(),
                error = %e,
                "recovery mail not sent"
            ),
        }
    }

    /// Spend `token` to set `new_password` at `now`; the account's handle
    /// on success. The password is checked first, and nothing is spent
    /// until the new hash is ready (§4.1.3 check order).
    ///
    /// Without multi-object transactions the steps are ordered so that a
    /// failure or crash between any two is safe (docs/decisions/0033):
    /// spending the token first only loses the token; storing the new hash
    /// and a fresh credential stamp, in one write, is the commit point,
    /// after which no older key verifies and no older bootstrap token
    /// registers one ([`Accounts::reset_password`]).
    pub async fn confirm(
        &self,
        token: &str,
        new_password: &str,
        now: i64,
    ) -> Result<String, ConfirmError> {
        check_length(new_password)?;
        let hash = tokens::token_hash(token).ok_or(ConfirmError::Invalid)?;
        let accounts = &self.accounts;
        let handle = accounts
            .resets
            .peek(&hash, now)
            .await?
            .ok_or(ConfirmError::Invalid)?;
        accounts
            .store
            .find_user(&handle)
            .await?
            .filter(|u| u.is_active() && !u.is_guest())
            .ok_or(ConfirmError::Invalid)?;
        let phc = accounts.passwords.hash(new_password).await?;
        // The spend decides: of two confirms of one token, one gets here.
        let spent = accounts.resets.consume(&hash, now).await?;
        if spent.as_deref() != Some(handle.as_str()) {
            return Err(ConfirmError::Invalid);
        }
        // The commit point, and the revocation after it, detached from this
        // request: neither a disconnected client nor an error answered
        // after the write landed can skip the revocation. Disabled
        // meanwhile: the guarded write refuses, and so do we.
        if !accounts.reset_password(&handle, phc, now).await? {
            return Err(ConfirmError::Invalid);
        }
        Ok(handle)
    }

    /// Issue a token for `handle` on behalf of `admin`, at `now`, for an
    /// admin to hand over (docs/decisions/0033). Mail is not involved.
    pub async fn issue_for_admin(
        &self,
        handle: &str,
        admin: &str,
        now: i64,
    ) -> Result<Issued, AdminIssueError> {
        let user = self
            .accounts
            .store
            .find_user(handle)
            .await?
            .ok_or(AdminIssueError::NotFound)?;
        if user.is_guest() {
            return Err(AdminIssueError::Guest);
        }
        if !user.is_active() {
            return Err(AdminIssueError::Disabled);
        }
        Ok(self
            .accounts
            .resets
            .issue(handle, Origin::Admin, admin, now)
            .await
            .map_err(StoreError::Db)?)
    }
}
