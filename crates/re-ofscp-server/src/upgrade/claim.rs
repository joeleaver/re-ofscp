//! `POST /api/me/claim` (§4.8.1): the guest becomes a new full account.
//!
//! The order of checks:
//!
//! 1. A local signer (the route's `403` for a remote one).
//! 2. The registration mode and the account invite, as for a
//!    registration (§4.1.1: checked first, before anything reveals whether
//!    a handle exists or costs a hash): `403 registration_closed` or
//!    `invite_required`.
//! 3. The handle (§2.2.1, not `guest_`, which also refuses the guest's own
//!    handle), the password's length and the display name: `400`.
//! 4. The caller is a guest: `409`. One past its `expiresAt` but not yet
//!    revoked is a guest like any other (§4.8.1, lost-conn/ofscp#69).
//! 5. The handle is not plainly taken (sparing the hash): `409`.
//! 6. Hash, record the upgrade, and run it (`run.rs`), which decides the
//!    handle for good (`409` if it was taken meanwhile).

use re_ofscp_types::Actor;
use re_ofscp_types::wire::GuestClaimRequest;

use super::record::{Kind, Record};
use super::{UpgradeError, run};
use crate::AppState;
use crate::accounts::password::check_length;
use crate::accounts::{CreateError, MAX_DISPLAY_NAME_CHARS, RegisterError, check_new_handle};
use crate::person_name::{self, NameError};

/// Claim `guest` as `req.handle`. Returns the new account's handle.
pub(super) async fn claim(
    state: &AppState,
    guest: &Actor,
    req: &GuestClaimRequest,
) -> Result<String, UpgradeError> {
    let accounts = &state.accounts;
    let now = state.verifier.now();
    // 2.
    let invite_hash = accounts
        .usable_invite(req.invite_token.as_deref(), &req.handle, now)
        .await
        .map_err(|e| match e {
            RegisterError::Closed => UpgradeError::Closed,
            RegisterError::InviteRequired => UpgradeError::InviteRequired,
            other => UpgradeError::Internal(other.to_string()),
        })?;
    // 3.
    check_new_handle(&req.handle).map_err(invalid)?;
    check_length(&req.password)?;
    let display_name = match req.display_name.as_deref() {
        None => None,
        Some(raw) => Some(
            person_name::display_name(raw, MAX_DISPLAY_NAME_CHARS)
                .map_err(|e| {
                    invalid(match e {
                        NameError::Length => CreateError::InvalidDisplayName,
                        NameError::ControlChar => CreateError::DisplayNameControlChar,
                    })
                })?
                .to_owned(),
        ),
    };
    // 4.
    let user = accounts.store.find_user(guest.handle()).await?;
    // A guest past its `expiresAt` but not yet revoked may still upgrade
    // (§4.8.1, lost-conn/ofscp#69): only revocation stops it, and a revoked
    // guest's request never verified.
    if !user.is_some_and(|u| u.is_guest()) {
        return Err(UpgradeError::NotGuest);
    }
    // 5.
    if accounts.store.find_user(&req.handle).await?.is_some() {
        return Err(UpgradeError::HandleTaken);
    }
    // 6.
    let rec = Record {
        guest: guest.handle().to_owned(),
        kind: Kind::Claim,
        target: req.handle.clone(),
        stage: Record::first_stage(Kind::Claim),
        password_hash: accounts.passwords.hash(&req.password).await?,
        display_name,
        invite_hash: Some(invite_hash),
    };
    // A claim already in flight for this guest is resumed if it is this
    // same one (an earlier request that failed part-way; its password
    // stands).
    let handle = req.handle.clone();
    run::start(
        state,
        rec,
        |e| e.kind == Kind::Claim && e.target == handle,
        now,
    )
    .await
}

fn invalid(e: CreateError) -> UpgradeError {
    UpgradeError::Invalid(e.to_string())
}
