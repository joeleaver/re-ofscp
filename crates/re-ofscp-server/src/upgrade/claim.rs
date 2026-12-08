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
//! 4. The caller is a guest: `409`; and not expired
//!    ([`super::EXPIRED_GUESTS_MAY_UPGRADE`]): `403`.
//! 5. The handle is not plainly taken (sparing the hash): `409`.
//! 6. Hash, record the upgrade, and run it (`run.rs`), which decides the
//!    handle for good (`409` if it was taken meanwhile).

use re_ofscp_types::Actor;
use re_ofscp_types::wire::GuestClaimRequest;

use super::record::{self, Created, Kind, Record};
use super::{UpgradeError, may_upgrade, run};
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
    let binding = user.and_then(|u| u.guest).ok_or(UpgradeError::NotGuest)?;
    if !may_upgrade(&binding, now) {
        return Err(UpgradeError::Expired);
    }
    // 5.
    if accounts.store.find_user(&req.handle).await?.is_some() {
        return Err(UpgradeError::HandleTaken);
    }
    // 6.
    let _turn = state.upgrades.turn(guest.handle()).await;
    let mut rec = match record::get(&state.db, guest.handle()).await? {
        Some(existing) => same_claim(existing, &req.handle)?,
        None => {
            let rec = Record {
                guest: guest.handle().to_owned(),
                kind: Kind::Claim,
                target: req.handle.clone(),
                stage: Record::first_stage(Kind::Claim),
                password_hash: accounts.passwords.hash(&req.password).await?,
                display_name,
                invite_hash: Some(invite_hash),
            };
            match record::create(&state.db, &rec, now).await? {
                Created::New => rec,
                Created::Existing(existing) => same_claim(existing, &req.handle)?,
            }
        }
    };
    run::drive(state, &mut rec).await?;
    Ok(rec.target)
}

fn invalid(e: CreateError) -> UpgradeError {
    UpgradeError::Invalid(e.to_string())
}

/// An upgrade already in flight for this guest: resumed if it is this same
/// claim (an earlier request that failed part-way; its password stands),
/// refused otherwise.
fn same_claim(existing: Record, handle: &str) -> Result<Record, UpgradeError> {
    if existing.kind == Kind::Claim && existing.target == handle {
        Ok(existing)
    } else {
        Err(UpgradeError::InProgress)
    }
}
