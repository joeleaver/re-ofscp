//! Running an upgrade's stages (docs/decisions/0032, *Stages*). The caller
//! holds the guest's turn ([`super::Upgrades::turn`]).
//!
//! 1. **Freeze** (every run until it finishes, before anything else): the
//!    guest's status becomes `upgrading`, so it can no longer log in or
//!    sign, nor be disabled, and it leaves the key cache. A guest found
//!    revoked by then ends an upgrade that may still be refused.
//! 2. **Starting** (merge): nothing more; the merge may still be refused.
//! 3. **Reserving** (claim): the new handle is held by a reservation row;
//!    taken means `409`, refused.
//! 4. **Redeeming** (claim, when the registration mode asked for an
//!    invite): the invite is redeemed for the new handle; spent on another
//!    handle meanwhile means `403 invite_required`, refused.
//! 5. **Rekeying**: the guest's WebSocket connections close with `4003`,
//!    and every step of the registry runs, twice: the second pass picks up
//!    what a request verified before the freeze wrote during the first.
//! 6. **Finishing**: a claim's reservation becomes the account, keeping the
//!    guest's profile; the guest row is deleted.
//! 7. **Settling**: once nothing the guest started can still write under
//!    its name, the sweeper runs the registry a last time and deletes the
//!    record ([`settle`]).
//!
//! A refusal (only before re-keying) is first recorded as the record's
//! stage, then undone: the reservation released, the guest thawed, and the
//! record deleted. A run that finds the refusal recorded only finishes the
//! undoing, so a refused upgrade never completes later.

use std::time::Duration;

use re_ofscp_types::Actor;

use super::UpgradeError;
use super::record::{self, Created, Kind, Record, Refusal, Stage};
use super::rekey::{Rekey, registry};
use crate::AppState;
use crate::accounts::upgrades::Freeze;

/// Passes over the registry while re-keying.
const PASSES: usize = 2;

/// How long settling waits for the notification queue to take what was
/// queued before it: a queue that stays busier than this is waited for on
/// the sweeper's next pass instead.
const FLUSH_WAIT: Duration = Duration::from_secs(10);

impl From<Refusal> for UpgradeError {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::HandleTaken => Self::HandleTaken,
            Refusal::InviteRequired => Self::InviteRequired,
            Refusal::Revoked => Self::Revoked,
        }
    }
}

fn actor(state: &AppState, handle: &str) -> Result<Actor, UpgradeError> {
    Actor::new(handle, state.accounts.domain.clone())
        .map_err(|e| UpgradeError::Internal(e.to_string()))
}

/// Record `fresh` and run it, at `now`. If the guest already has an
/// upgrade in flight, it is resumed when `same` says it is this one, and
/// this request is refused (`409`) otherwise; but one whose refusal a
/// crash left half undone is undone first and does not stand in the way.
/// Returns the target's handle.
pub(super) async fn start(
    state: &AppState,
    fresh: Record,
    same: impl Fn(&Record) -> bool,
    now: i64,
) -> Result<String, UpgradeError> {
    let _turn = state.upgrades.turn(&fresh.guest).await;
    // A second round only after undoing an earlier refusal.
    for _ in 0..2 {
        let existing = match record::get(&state.db, &fresh.guest).await? {
            Some(e) => Some(e),
            None => match record::create(&state.db, &fresh, now).await? {
                Created::New => None,
                Created::Existing(e) => Some(e),
            },
        };
        let mut rec = match existing {
            None => fresh.clone(),
            Some(e) if same(&e) => e,
            Some(mut e) if matches!(e.stage, Stage::Refused(_)) => {
                match drive(state, &mut e).await {
                    Err(UpgradeError::Internal(m)) => return Err(UpgradeError::Internal(m)),
                    _ => continue,
                }
            }
            Some(_) => return Err(UpgradeError::InProgress),
        };
        drive(state, &mut rec).await?;
        return Ok(rec.target);
    }
    Err(UpgradeError::InProgress)
}

/// Carry `rec` to its end: `Ok` once the upgrade finished (it is then
/// settling), or the error it was refused with (and undone). `Internal`
/// leaves it to be resumed.
pub(super) async fn drive(state: &AppState, rec: &mut Record) -> Result<(), UpgradeError> {
    let accounts = &state.accounts;
    if matches!(
        rec.stage,
        Stage::Starting | Stage::Reserving | Stage::Redeeming | Stage::Rekeying
    ) {
        match accounts.store.freeze_guest(&rec.guest).await? {
            Freeze::Frozen => {
                accounts.keys.invalidate(&rec.guest);
                accounts.tokens.revoke_handle(&rec.guest);
            }
            Freeze::Disabled | Freeze::Gone if rec.stage.refusable() => {
                let now = state.verifier.now();
                let refused = Stage::Refused(Refusal::Revoked);
                if !move_on(state, rec, refused, now).await? {
                    return ended_elsewhere(state, rec).await;
                }
            }
            // Re-keying has begun: it only goes forward. (A frozen guest
            // cannot be disabled, so this is a guest deleted meanwhile.)
            Freeze::Disabled | Freeze::Gone => {}
        }
    }
    loop {
        let now = state.verifier.now();
        record::touch(&state.db, &rec.guest, now).await?;
        let next = match rec.stage {
            Stage::Starting => Stage::Rekeying,
            Stage::Reserving => {
                let name = rec.display_name.as_deref().unwrap_or(&rec.target);
                match accounts
                    .store
                    .reserve_claim(&rec.target, name, &rec.password_hash, &rec.guest, now)
                    .await
                {
                    Ok(()) if rec.invite_hash.is_some() => Stage::Redeeming,
                    Ok(()) => Stage::Rekeying,
                    Err(crate::accounts::StoreError::HandleTaken) => {
                        Stage::Refused(Refusal::HandleTaken)
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Stage::Redeeming => match &rec.invite_hash {
                Some(hash) if !accounts.invites.redeem(hash, &rec.target, now).await? => {
                    Stage::Refused(Refusal::InviteRequired)
                }
                _ => Stage::Rekeying,
            },
            Stage::Rekeying => {
                rekey(state, rec).await?;
                Stage::Finishing
            }
            Stage::Finishing => {
                finish(state, rec).await?;
                Stage::Settling
            }
            Stage::Settling => return Ok(()),
            Stage::Refused(why) => {
                undo(state, rec).await?;
                return Err(why.into());
            }
        };
        if !move_on(state, rec, next, now).await? {
            return ended_elsewhere(state, rec).await;
        }
    }
}

/// Move `rec` from its stage to `next` at `now`. If another run moved it
/// first, carry on from where that left it. `false` if the record is gone.
async fn move_on(
    state: &AppState,
    rec: &mut Record,
    next: Stage,
    now: i64,
) -> Result<bool, UpgradeError> {
    if record::advance(&state.db, &rec.guest, rec.stage, next, now).await? {
        rec.stage = next;
        return Ok(true);
    }
    match record::get(&state.db, &rec.guest).await? {
        Some(current) => {
            *rec = current;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// The re-keying context of `rec`.
fn context<'a>(state: &'a AppState, rec: &Record) -> Result<Rekey<'a>, UpgradeError> {
    Ok(Rekey {
        state,
        kind: rec.kind,
        guest: actor(state, &rec.guest)?,
        target: actor(state, &rec.target)?,
    })
}

/// Run every step of the registry `passes` times.
async fn run_registry(r: &Rekey<'_>, passes: usize) -> Result<(), UpgradeError> {
    let guest = r.guest.handle();
    for _ in 0..passes {
        for step in registry() {
            record::touch(&r.state.db, guest, r.state.verifier.now()).await?;
            step.run(r).await.map_err(|e| {
                UpgradeError::Internal(format!("re-keying {:?}: {e}", step.tables()))
            })?;
        }
    }
    Ok(())
}

/// Stage 5: close the guest's connections, then run the registry.
async fn rekey(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let r = context(state, rec)?;
    state.ws.revoke_actor(&r.guest);
    run_registry(&r, PASSES).await
}

/// Stage 6.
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
    // A connection opened with a signature verified just before the
    // freeze closes now.
    state.ws.revoke_actor(&actor(state, &rec.guest)?);
    Ok(())
}

/// Stage 7, run by the sweeper once the finished upgrade `rec` has been
/// idle for [`super::RESUME_AFTER_SECS`]: if no request or connection of
/// the guest is still being handled in this process, and the notification
/// queue has taken what was queued so far, run the registry once more,
/// re-keying what landed late under the guest's name, and delete the
/// record. `false` if something of the guest's is still running: the
/// sweeper tries again on its next pass (docs/decisions/0032, *Writes
/// that land late*).
pub(super) async fn settle(state: &AppState, rec: &Record) -> Result<bool, UpgradeError> {
    let r = context(state, rec)?;
    if state.upgrades.in_flight().busy(&r.guest) || state.ws.registry().is_connected(&r.guest) {
        return Ok(false);
    }
    if tokio::time::timeout(FLUSH_WAIT, state.notifications.flush())
        .await
        .is_err()
    {
        return Ok(false);
    }
    run_registry(&r, 1).await?;
    record::delete(&state.db, &rec.guest).await?;
    Ok(true)
}

/// Undo an upgrade whose refusal is recorded, the record last: a crash
/// part way leaves the refusal for a resumed run, which only finishes
/// undoing it.
async fn undo(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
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

/// The record vanished under a run: another run settled it (the guest row
/// is gone) or undid its refusal.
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
