//! Running an upgrade's stages (docs/decisions/0032, *Stages*). The caller
//! holds the guest's turn ([`super::Upgrades::turn`]).
//!
//! 1. **Freeze** (every run, before anything else): the guest's status
//!    becomes `upgrading`, so it can no longer log in or sign, and it
//!    leaves the key cache. A guest revoked meanwhile ends a claim that may
//!    still be refused.
//! 2. **Reserving** (claim): the new handle is held by a reservation row;
//!    taken means `409`, refused.
//! 3. **Redeeming** (claim, when the registration mode asked for an
//!    invite): the invite is redeemed for the new handle; spent on another
//!    handle meanwhile means `403 invite_required`, refused.
//! 4. **Rekeying**: the guest's WebSocket connections close with `4003`,
//!    and every step of the registry runs, twice: the second pass picks up
//!    what a request verified before the freeze wrote during the first.
//! 5. **Finishing**: a claim's reservation becomes the account, keeping the
//!    guest's profile; the guest row is deleted, and the record last.
//!
//! A refusal (only in stages 2 and 3) undoes what the upgrade did: the
//! guest is thawed, the reservation released and the record deleted.

use re_ofscp_types::Actor;

use super::UpgradeError;
use super::record::{self, Kind, Record, Stage};
use super::rekey::{Rekey, registry};
use crate::AppState;
use crate::accounts::upgrades::Freeze;

/// Passes over the registry while re-keying.
const PASSES: usize = 2;

fn actor(state: &AppState, handle: &str) -> Result<Actor, UpgradeError> {
    Actor::new(handle, state.accounts.domain.clone())
        .map_err(|e| UpgradeError::Internal(e.to_string()))
}

/// Carry `rec` to its end: `Ok` once the upgrade finished, or the error it
/// was refused with (and undone). `Internal` leaves it to be resumed.
pub(super) async fn drive(state: &AppState, rec: &mut Record) -> Result<(), UpgradeError> {
    let accounts = &state.accounts;
    if rec.stage != Stage::Finishing {
        match accounts.store.freeze_guest(&rec.guest).await? {
            Freeze::Frozen => {
                accounts.keys.invalidate(&rec.guest);
                accounts.tokens.revoke_handle(&rec.guest);
            }
            Freeze::Disabled | Freeze::Gone if rec.stage.refusable() => {
                refuse(state, rec).await?;
                return Err(UpgradeError::Revoked);
            }
            // Re-keying has begun: it only goes forward.
            Freeze::Disabled | Freeze::Gone => {}
        }
    }
    loop {
        let now = state.verifier.now();
        record::touch(&state.db, &rec.guest, now).await?;
        let next = match rec.stage {
            Stage::Reserving => {
                let name = rec.display_name.as_deref().unwrap_or(&rec.target);
                match accounts
                    .store
                    .reserve_claim(&rec.target, name, &rec.password_hash, &rec.guest, now)
                    .await
                {
                    Ok(()) => {}
                    Err(crate::accounts::StoreError::HandleTaken) => {
                        refuse(state, rec).await?;
                        return Err(UpgradeError::HandleTaken);
                    }
                    Err(e) => return Err(e.into()),
                }
                if rec.invite_hash.is_some() {
                    Stage::Redeeming
                } else {
                    Stage::Rekeying
                }
            }
            Stage::Redeeming => {
                if let Some(hash) = &rec.invite_hash
                    && !accounts.invites.redeem(hash, &rec.target, now).await?
                {
                    refuse(state, rec).await?;
                    return Err(UpgradeError::InviteRequired);
                }
                Stage::Rekeying
            }
            Stage::Rekeying => {
                rekey(state, rec).await?;
                Stage::Finishing
            }
            Stage::Finishing => return finish(state, rec).await,
        };
        if !record::advance(&state.db, &rec.guest, rec.stage, next, now).await? {
            // Another run moved it on: carry on from where it is.
            match record::get(&state.db, &rec.guest).await? {
                Some(current) => *rec = current,
                None => return ended_elsewhere(state, rec).await,
            }
        } else {
            rec.stage = next;
        }
    }
}

/// Stage 4: close the guest's connections, then run the registry.
async fn rekey(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let guest = actor(state, &rec.guest)?;
    state.ws.revoke_actor(&guest);
    let r = Rekey {
        state,
        kind: rec.kind,
        guest,
        target: actor(state, &rec.target)?,
    };
    for _ in 0..PASSES {
        for step in registry() {
            record::touch(&state.db, &rec.guest, state.verifier.now()).await?;
            step.run(&r).await.map_err(|e| {
                UpgradeError::Internal(format!("re-keying {:?}: {e}", step.tables()))
            })?;
        }
    }
    Ok(())
}

/// Stage 5.
async fn finish(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let accounts = &state.accounts;
    match rec.kind {
        Kind::Claim => {
            accounts
                .store
                .finish_claim(&rec.guest, &rec.target, rec.display_name.as_deref())
                .await?;
        }
        Kind::Merge => accounts.store.delete_upgraded_guest(&rec.guest).await?,
    }
    accounts.keys.invalidate(&rec.guest);
    accounts.keys.invalidate(&rec.target);
    record::delete(&state.db, &rec.guest).await?;
    // A connection opened with a signature verified just before the
    // freeze closes now.
    state.ws.revoke_actor(&actor(state, &rec.guest)?);
    Ok(())
}

/// Undo an upgrade refused in stage 2 or 3, the record last: a crash part
/// way leaves it for a resumed run, which meets the same refusal (the
/// handle still taken, the invite still spent, the guest still revoked).
async fn refuse(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let accounts = &state.accounts;
    if rec.kind == Kind::Claim {
        accounts
            .store
            .release_claim(&rec.target, &rec.guest)
            .await?;
    }
    accounts.store.unfreeze_guest(&rec.guest).await?;
    accounts.keys.invalidate(&rec.guest);
    record::delete(&state.db, &rec.guest).await?;
    Ok(())
}

/// The record vanished under a run: another run finished it (the guest
/// row is gone) or refused it.
async fn ended_elsewhere(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let guest = state.accounts.store.find_user(&rec.guest).await?;
    if guest.is_some_and(|g| g.is_guest()) {
        Err(UpgradeError::Internal(format!(
            "the upgrade of {} was refused by another run",
            rec.guest
        )))
    } else {
        Ok(())
    }
}
