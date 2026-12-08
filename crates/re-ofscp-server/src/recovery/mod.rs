//! Account recovery (spec §4.1.3, lost-conn/ofscp#71; docs/decisions/0033).
//!
//! A user who forgot their password asks for a recovery token
//! (`POST /api/auth/recover`); if their account has a `recoveryEmail`, a
//! token is mailed to it ([`delivery`]). The token,
//! presented with a new password (`POST /api/auth/recover/confirm`), sets
//! the password and ends every credential issued before: device keys,
//! bootstrap tokens and other recovery tokens.
//!
//! Without a configured [`crate::mail::MailSender`] the provider cannot
//! deliver tokens: discovery does not advertise `recovery_endpoint` and
//! `/recover` answers `503` with no `Retry-After` (#71 step 3).
//!
//! An admin can also issue a token by hand (`POST
//! /api/admin/accounts/{handle}/recovery-token`) and pass it to the user
//! out of band, the fallback for an account with no recovery address or a
//! provider with no mail. #71, as merged, speaks only of mailed tokens and
//! does not say whether a provider may issue them another way; the oracle
//! raised that question on it. Until the spec answers, confirm is served whether or not mail is configured, behind
//! [`CONFIRM_SERVED_WITHOUT_MAIL`], and admin tokens meet every requirement
//! #71 places on mailed ones (decision 0033).

pub mod delivery;
pub mod routes;
pub mod tokens;

use std::sync::Arc;

use delivery::{Delivery, Enqueued};
use re_ofscp_types::Authority;
use tokens::{Issued, Kind, RecoveryTokens};

use crate::accounts::password::{BUSY_RETRY_SECS, check_length};
use crate::accounts::{AccountStore, Accounts, PasswordError, StoreError, User};
use crate::db::{Db, DbError};
use crate::mail::MailSender;
use crate::problem::Problem;
use crate::signing::Clock;

/// Whether `POST /api/auth/recover/confirm` is served when no mail sender
/// is configured, so that admin-issued tokens can be redeemed.
///
/// **Pending the spec's answer on out-of-band tokens.** lost-conn/ofscp#71
/// specifies tokens delivered by mail only; whether a provider may also
/// hand them out another way (here: an admin, to the user) is the question
/// the oracle raised on it. If the spec settles that it may not, set this to
/// `false` and remove the admin route: confirm then answers `503`, like
/// `/recover`, whenever mail is not configured.
pub const CONFIRM_SERVED_WITHOUT_MAIL: bool = true;

/// Why an admin could not issue a token.
#[derive(Debug, thiserror::Error)]
pub enum AdminIssueError {
    /// No account has that handle.
    #[error("no such account")]
    NotFound,
    /// Guests have no password to reset (§4.8).
    #[error("guests have no password")]
    Guest,
    /// The account is disabled.
    #[error("the account is disabled")]
    Disabled,
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Token storage failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// The recovery service.
#[derive(Debug)]
pub struct Recovery {
    tokens: RecoveryTokens,
    delivery: Option<Delivery>,
}

impl Recovery {
    /// Recovery over `tokens`, mailing through `delivery` when mail is
    /// configured.
    pub fn new(tokens: RecoveryTokens, delivery: Option<Delivery>) -> Self {
        Self { tokens, delivery }
    }

    /// Recovery for the provider `domain`, its tokens in `db`; with a
    /// `mail` sender, `workers` delivery workers are started on `runtime`.
    pub fn start(
        runtime: &tokio::runtime::Handle,
        domain: Authority,
        db: Arc<Db>,
        accounts: AccountStore,
        mail: Option<Arc<dyn MailSender>>,
        clock: Arc<dyn Clock>,
        workers: usize,
    ) -> Self {
        let tokens = RecoveryTokens::new(db);
        let delivery = mail.map(|mail| {
            delivery::start(
                runtime,
                delivery::Worker {
                    domain,
                    accounts,
                    tokens: tokens.clone(),
                    mail,
                    clock,
                    per_account: Arc::new(delivery::per_account_limit()),
                },
                workers,
            )
        });
        Self::new(tokens, delivery)
    }

    /// Whether this provider can deliver recovery tokens, and so
    /// advertises `recovery_endpoint` (#71: MUST when it supports
    /// recovery, and only when mail can be delivered).
    pub fn advertised(&self) -> bool {
        self.delivery.is_some()
    }

    /// Whether confirm is served (see [`CONFIRM_SERVED_WITHOUT_MAIL`]).
    pub fn serves_confirm(&self) -> bool {
        self.advertised() || CONFIRM_SERVED_WITHOUT_MAIL
    }

    /// The token store.
    pub fn tokens(&self) -> &RecoveryTokens {
        &self.tokens
    }

    /// Accept a recovery request for `handle`, already checked against
    /// §2.2.1 and charged to its client: `Ok` means answer `202`.
    ///
    /// Nothing here depends on whether `handle` names an account: the
    /// lookup, the per-account limit and the mail happen after the
    /// response ([`delivery`]). `503` when mail is not configured (no
    /// `Retry-After`) or delivery is saturated (with one).
    pub fn request(&self, handle: &str) -> Result<(), Problem> {
        let Some(delivery) = &self.delivery else {
            return Err(Problem::service_unavailable_indefinitely()
                .with_detail("account recovery by mail is not available on this provider"));
        };
        match delivery.enqueue(handle) {
            Enqueued::Queued => Ok(()),
            Enqueued::Full => Err(
                Problem::service_unavailable(delivery::QUEUE_FULL_RETRY_SECS)
                    .with_detail("too many recovery requests in progress; retry later"),
            ),
        }
    }

    /// Redeem `token`, setting the account's password to `new_password`
    /// (#71, `POST /api/auth/recover/confirm`), at `now`.
    ///
    /// In #71's order: a password breaking §4.1.4 is `400 bad_request` and
    /// spends nothing; then a token that is unknown, expired, used or
    /// superseded, or whose account is disabled, deleted or a guest, is
    /// `400 recovery_token_invalid`, one code for all. On success the token
    /// is spent, the password set, every device key revoked (§4.7.1) and
    /// every bootstrap and other recovery token of the account invalidated.
    pub async fn confirm(
        &self,
        accounts: &Accounts,
        token: &str,
        new_password: &str,
        now: i64,
    ) -> Result<(), Problem> {
        if !self.serves_confirm() {
            return Err(Problem::service_unavailable_indefinitely()
                .with_detail("account recovery is not available on this provider"));
        }
        if token.is_empty() {
            return Err(Problem::bad_request().with_detail("token must not be empty"));
        }
        // #71 step 1 counts characters (the schema's `minLength`), the
        // password rules of step 2 (§4.1.4, `check_length`) count bytes:
        // both apply, neither spending the token.
        if new_password.chars().count() < crate::accounts::password::MIN_PASSWORD_LEN
            || check_length(new_password).is_err()
        {
            return Err(Problem::bad_request().with_detail(format!(
                "newPassword must be at least {} characters and at most {} bytes",
                crate::accounts::password::MIN_PASSWORD_LEN,
                crate::accounts::password::MAX_PASSWORD_LEN,
            )));
        }
        let invalid = || {
            Problem::recovery_token_invalid()
                .with_detail("the recovery token is invalid, expired or already used")
        };
        let Some(hash) = tokens::token_hash(token) else {
            return Err(invalid());
        };
        let Some(live) = self
            .tokens
            .find_live(&hash, now)
            .await
            .map_err(server_error)?
        else {
            return Err(invalid());
        };
        let user = match accounts.store.find_user(&live.handle).await {
            Ok(Some(u)) if u.is_active() && !u.is_guest() => u,
            Ok(_) => return Err(invalid()),
            Err(e) => return Err(server_error(e)),
        };
        // Hash before spending the token, so a saturated hasher (`503`)
        // leaves it usable.
        let new_hash = accounts
            .passwords
            .hash(new_password)
            .await
            .map_err(password_error)?;
        // The account's lock (tokens.rs) is held from the spend to the
        // reset, so no token of the account is issued or redeemed in
        // between. Under it: spend this token, end the account's other
        // tokens, then change the password. Each step only takes
        // credentials away, so a failure part-way (`500`) leaves the old
        // password with fewer ways in, never a new password with another
        // recovery token still live; the user asks again.
        let _serial = self.tokens.lock(&user.handle).await;
        if !self
            .tokens
            .consume(&live.token_hash, &user.handle, now)
            .await
            .map_err(server_error)?
        {
            return Err(invalid());
        }
        self.tokens
            .invalidate_all(&user.handle)
            .await
            .map_err(server_error)?;
        if !accounts
            .reset_password(&user, &new_hash, now)
            .await
            .map_err(server_error)?
        {
            // Disabled, or its password changed, since it was read.
            return Err(invalid());
        }
        tracing::info!(handle = %user.handle, "password reset by account recovery");
        Ok(())
    }

    /// Issue a token for `handle` on behalf of the admin `admin`, at `now`,
    /// superseding the account's earlier unused tokens.
    pub async fn issue_by_admin(
        &self,
        accounts: &Accounts,
        handle: &str,
        admin: &str,
        now: i64,
    ) -> Result<Issued, AdminIssueError> {
        let user: User = accounts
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
            .tokens
            .issue(&user.handle, Kind::Admin, admin, now)
            .await?)
    }
}

fn server_error(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "account recovery failed");
    Problem::internal()
}

fn password_error(e: PasswordError) -> Problem {
    match e {
        PasswordError::Busy => Problem::service_unavailable(BUSY_RETRY_SECS)
            .with_detail("too many sign-ins in progress; retry shortly"),
        other => server_error(other),
    }
}
