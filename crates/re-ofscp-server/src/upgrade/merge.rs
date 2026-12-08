//! `POST /api/me/merge` (§4.8.1): the guest is folded into an existing
//! full account on this provider, authenticated by its password.
//!
//! The order of checks:
//!
//! 1. A local signer (the route's `403` for a remote one).
//! 2. The caller is a guest: `409`; and not expired
//!    ([`super::EXPIRED_GUESTS_MAY_UPGRADE`]): `403`.
//! 3. The target is not the caller: `409`. (A guest has no password, so
//!    this answers what step 4 would only answer `401`.)
//! 4. The target's handle and password, exactly as a login checks them:
//!    the per-handle lockout (`429`), and one password verification
//!    whether or not the handle names an active full account, so an
//!    unknown handle, an account without a password (a guest) and a wrong
//!    password are one `401`, alike in body and in time.
//! 5. A guest whom a disputed ownership keeps from merging: `409`, after
//!    the `401` (§5.7). No guest owns a group here, nor holds role `owner`
//!    (docs/decisions/0026, 0031), so no ownership is ever disputed by a
//!    guest and this never applies (docs/decisions/0032).
//! 6. Record the upgrade and run it (`run.rs`).

use re_ofscp_types::wire::GuestMergeRequest;
use re_ofscp_types::{Actor, is_valid_handle};

use super::record::{self, Created, Kind, Record};
use super::{UpgradeError, may_upgrade, run};
use crate::AppState;

/// Merge `guest` into the account `req.handle`. Returns its handle.
pub(super) async fn merge(
    state: &AppState,
    guest: &Actor,
    req: &GuestMergeRequest,
) -> Result<String, UpgradeError> {
    let accounts = &state.accounts;
    let now = state.verifier.now();
    // 2.
    let user = accounts.store.find_user(guest.handle()).await?;
    let binding = user.and_then(|u| u.guest).ok_or(UpgradeError::NotGuest)?;
    if !may_upgrade(&binding, now) {
        return Err(UpgradeError::Expired);
    }
    // 3.
    if req.handle == guest.handle() {
        return Err(UpgradeError::SameAccount);
    }
    // 4.
    let target = authenticate(state, req, now).await?;
    // 6.
    let _turn = state.upgrades.turn(guest.handle()).await;
    let mut rec = match record::get(&state.db, guest.handle()).await? {
        Some(existing) => same_merge(existing, &target)?,
        None => {
            let rec = Record {
                guest: guest.handle().to_owned(),
                kind: Kind::Merge,
                target: target.clone(),
                stage: Record::first_stage(Kind::Merge),
                password_hash: String::new(),
                display_name: None,
                invite_hash: None,
            };
            match record::create(&state.db, &rec, now).await? {
                Created::New => rec,
                Created::Existing(existing) => same_merge(existing, &target)?,
            }
        }
    };
    run::drive(state, &mut rec).await?;
    Ok(rec.target)
}

/// Step 4: the handle of the active full account `req` authenticates.
async fn authenticate(
    state: &AppState,
    req: &GuestMergeRequest,
    now: i64,
) -> Result<String, UpgradeError> {
    let accounts = &state.accounts;
    // An invalid handle cannot exist: answered like an unknown one, but
    // kept out of the lockout table (as a login does).
    let valid = is_valid_handle(&req.handle);
    if valid {
        accounts
            .login_backoff
            .attempt(&req.handle, now)
            .map_err(|l| UpgradeError::Limited(l.retry_after))?;
    }
    // A fault before the password is decided does not count against the
    // account.
    let undecided = |e: UpgradeError| {
        if valid {
            accounts.login_backoff.refund(&req.handle);
        }
        e
    };
    let user = if valid {
        accounts
            .store
            .find_user(&req.handle)
            .await
            .map_err(|e| undecided(e.into()))?
    } else {
        None
    };
    let active = user.filter(|u| u.is_active() && !u.is_guest());
    let ok = accounts
        .passwords
        .verify(
            &req.password,
            active.as_ref().map(|u| u.password_hash.as_str()),
        )
        .await
        .map_err(|e| undecided(e.into()))?;
    let Some(target) = active.filter(|_| ok) else {
        return Err(UpgradeError::Unauthorized);
    };
    accounts.login_backoff.succeed(&target.handle);
    Ok(target.handle)
}

/// An upgrade already in flight for this guest: resumed if it is this same
/// merge, refused otherwise.
fn same_merge(existing: Record, target: &str) -> Result<Record, UpgradeError> {
    if existing.kind == Kind::Merge && existing.target == target {
        Ok(existing)
    } else {
        Err(UpgradeError::InProgress)
    }
}
