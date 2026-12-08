//! Registration (spec §4.1.1, lost-conn/ofscp#18) in the operator's mode,
//! and issuing account invites.
//!
//! - `invite` (the default): an account invite is required.
//! - `open`: anyone may register; an `inviteToken` is ignored, a pinned
//!   handle included (§4.1.1 MUST), and nothing is redeemed.
//! - `closed`: `403 registration_closed`.
//!
//! The order of checks is the spec's: the registration mode and the invite
//! are checked **before** anything reveals whether a handle exists or costs
//! a password hash, so a caller without a usable invite learns nothing and
//! cannot make the provider hash. The per-source rate limit (§4.1.5)
//! applies in every mode, and open mode's creation budgets only to a
//! request that passes `Accounts::check_request` (`routes.rs`, `limits.rs`).

use re_ofscp_types::auth::{RegistrationMode, RegistrationRequest};

use super::invites::{
    DEFAULT_INVITE_TTL_SECS, IssuedInvite, MAX_INVITE_TTL_SECS, new_token, token_hash,
};
use super::password::check_length;
use super::pending::{self, Held};
use super::recovery_email;
use super::{Accounts, CreateError, PasswordError, StoreError, User, check_new_handle};
use crate::db::DbError;

/// Why a registration was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The provider does not accept self-registration: `403
    /// registration_closed`.
    #[error("registration is closed")]
    Closed,
    /// No invite, or one that is unknown, expired, used, or pinned to
    /// another handle (deliberately one case): `403 invite_required`.
    #[error("a usable account invite is required")]
    InviteRequired,
    /// Invalid handle, password or recovery address: `400`.
    #[error(transparent)]
    Invalid(CreateError),
    /// The handle is taken: `409`.
    #[error("handle already taken")]
    HandleTaken,
    /// Hashing is saturated: `503`.
    #[error("password hashing is saturated")]
    Busy,
    /// Storage or hashing failed: `500`.
    #[error("registration failed: {0}")]
    Internal(String),
}

impl From<PasswordError> for RegisterError {
    fn from(e: PasswordError) -> Self {
        match e {
            PasswordError::Length => Self::Invalid(CreateError::Password(e)),
            PasswordError::Busy => Self::Busy,
            PasswordError::Internal(m) => Self::Internal(m),
        }
    }
}

impl From<DbError> for RegisterError {
    fn from(e: DbError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<StoreError> for RegisterError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::HandleTaken => Self::HandleTaken,
            StoreError::Db(e) => e.into(),
        }
    }
}

/// Why an invite could not be issued.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteError {
    /// The pinned handle is not a valid registration handle (§2.2.1).
    #[error(transparent)]
    InvalidHandle(CreateError),
    /// The pinned handle is already registered.
    #[error("handle already taken")]
    HandleTaken,
    /// The lifetime is not between 1 second and the maximum.
    #[error("invite lifetime must be 1 to {MAX_INVITE_TTL_SECS} seconds")]
    InvalidLifetime,
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<DbError> for InviteError {
    fn from(e: DbError) -> Self {
        Self::Store(StoreError::Db(e))
    }
}

impl Accounts {
    /// Issue an account invite, optionally pinned to `handle`, valid for
    /// `ttl_secs` (default [`DEFAULT_INVITE_TTL_SECS`]). `created_by` names
    /// the issuing admin. Issued in any registration mode, so invites can
    /// be prepared before the provider opens to them.
    pub async fn create_invite(
        &self,
        handle: Option<&str>,
        ttl_secs: Option<i64>,
        created_by: &str,
        now: i64,
    ) -> Result<IssuedInvite, InviteError> {
        let ttl = ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS);
        if !(1..=MAX_INVITE_TTL_SECS).contains(&ttl) {
            return Err(InviteError::InvalidLifetime);
        }
        if let Some(h) = handle {
            check_new_handle(h).map_err(InviteError::InvalidHandle)?;
            if self.store.find_user(h).await?.is_some() {
                return Err(InviteError::HandleTaken);
            }
        }
        let token = new_token()?;
        let hash = token_hash(&token)
            .ok_or_else(|| DbError::Query("minted an unrecognisable invite token".to_owned()))?;
        let expires_at = now + ttl;
        self.invites
            .create(&hash, handle, created_by, now, expires_at)
            .await?;
        Ok(IssuedInvite {
            link: format!("https://{}/register?invite={token}", self.domain),
            token,
            handle: handle.map(str::to_owned),
            expires_at,
        })
    }

    /// What the registration mode asks of `handle` being registered at
    /// `now` with `token`: what a registration (§4.1.1) and a guest claim
    /// (§4.8.1) check first, before anything reveals whether a handle
    /// exists. `Closed` when registration is closed; `None` when it is
    /// open (a token is ignored); otherwise the invite's hash, as
    /// [`Self::invite_for`] checks it.
    pub(crate) async fn usable_invite(
        &self,
        token: Option<&str>,
        handle: &str,
        now: i64,
    ) -> Result<Option<String>, RegisterError> {
        match self.registration {
            // The configuration only holds known modes; an unknown one
            // fails closed.
            RegistrationMode::Closed | RegistrationMode::Other(_) => Err(RegisterError::Closed),
            RegistrationMode::Open => Ok(None),
            RegistrationMode::Invite => self.invite_for(token, handle, now).await.map(Some),
        }
    }

    /// The hash of `token`, if it lets `handle` be registered at `now` on
    /// an `invite` provider: `InviteRequired` for no token, or one unknown,
    /// expired, pinned to another handle, or used by another handle or for
    /// a handle that is already an account.
    async fn invite_for(
        &self,
        token: Option<&str>,
        handle: &str,
        now: i64,
    ) -> Result<String, RegisterError> {
        let hash = token
            .and_then(token_hash)
            .ok_or(RegisterError::InviteRequired)?;
        let invite = self
            .invites
            .find_live(&hash, now)
            .await?
            .ok_or(RegisterError::InviteRequired)?;
        if invite.handle.as_deref().is_some_and(|h| h != handle) {
            return Err(RegisterError::InviteRequired);
        }
        // A used invite is spent, except to resume its own handle's
        // registration (or claim) when that never made the account (its
        // request crashed or failed after redeeming; docs/decisions/0012):
        // a pending registration is not an account, so `find_user` does not
        // see it. The lookup only answers a caller holding this invite, for
        // the handle it was redeemed for.
        if let Some(by) = &invite.used_by
            && (by != handle || self.store.find_user(handle).await?.is_some())
        {
            return Err(RegisterError::InviteRequired);
        }
        Ok(hash)
    }

    /// Register a full account (§4.1.1). The display name starts as the
    /// handle (the registration request carries none).
    pub async fn register(
        &self,
        req: &RegistrationRequest,
        now: i64,
    ) -> Result<User, RegisterError> {
        // 1. The mode and the invite, before anything else.
        match self.registration {
            // The configuration only holds known modes; an unknown one
            // fails closed.
            RegistrationMode::Closed | RegistrationMode::Other(_) => Err(RegisterError::Closed),
            RegistrationMode::Open => self.register_open(req, now).await,
            RegistrationMode::Invite => self.register_invited(req, now).await,
        }
    }

    /// Check the handle, password and recovery address of `req`: the
    /// checks that need no state. Open mode runs them before charging the
    /// creation budgets (`routes.rs`), so a request that cannot make an
    /// account never spends them; `register` runs them again regardless.
    pub(super) fn check_request(req: &RegistrationRequest) -> Result<(), RegisterError> {
        check_new_handle(&req.handle).map_err(RegisterError::Invalid)?;
        check_length(&req.password)?;
        if let Some(e) = &req.recovery_email {
            recovery_email::check(e).map_err(|e| RegisterError::Invalid(e.into()))?;
        }
        Ok(())
    }

    /// An `open` provider's registration: no invite is needed, and an
    /// `inviteToken` sent anyway is ignored, whatever it is or pins
    /// (§4.1.1). The account is the only object written, so a plain
    /// `@unique` create decides a race for the handle (no pending row).
    async fn register_open(
        &self,
        req: &RegistrationRequest,
        now: i64,
    ) -> Result<User, RegisterError> {
        Self::check_request(req)?;
        // Only spares a hash for a handle that is plainly taken; the create
        // decides.
        if self.store.find_user(&req.handle).await?.is_some() {
            return Err(RegisterError::HandleTaken);
        }
        let password_hash = self.passwords.hash(&req.password).await?;
        Ok(self
            .store
            .create_user(
                &req.handle,
                &req.handle,
                &password_hash,
                req.recovery_email.as_deref(),
                now,
            )
            .await?)
    }

    /// An `invite` provider's registration: the invite is checked first,
    /// then redeemed for the handle once it holds it (`pending.rs`).
    async fn register_invited(
        &self,
        req: &RegistrationRequest,
        now: i64,
    ) -> Result<User, RegisterError> {
        let hash = self
            .invite_for(req.invite_token.as_deref(), &req.handle, now)
            .await?;

        // 2. The handle, password and recovery address, then hash. The
        // lookup only spares a hash for a handle that is plainly taken: it
        // holds nothing, and the pending create below is what decides.
        Self::check_request(req)?;
        if self.store.find_user(&req.handle).await?.is_some() {
            return Err(RegisterError::HandleTaken);
        }
        let password_hash = self.passwords.hash(&req.password).await?;

        // 3. Hold the handle (a pending account), redeem the invite for it,
        // then activate (docs/decisions/0012). The handle is decided first,
        // so losing it never touches the invite; the redemption is never
        // undone, so the invite only ever makes the account `req.handle`.
        // A live pending account of this same invite is joined only with
        // its password: a retried or duplicated request finishes it, while
        // another password is a rival, refused until it goes stale. A
        // failure from here on leaves an invisible pending account that a
        // retry with this handle, invite and password finishes.
        let held = match self
            .store
            .create_pending(
                &req.handle,
                &req.handle,
                &password_hash,
                &hash,
                req.recovery_email.as_deref(),
                now,
            )
            .await?
        {
            Held::Created(p) => p,
            Held::Joinable(p, stored) => {
                if !self.passwords.verify(&req.password, Some(&stored)).await? {
                    return Err(RegisterError::HandleTaken);
                }
                p
            }
        };
        pending::complete(&self.store, &self.invites, &hash, &held, now).await
    }
}
