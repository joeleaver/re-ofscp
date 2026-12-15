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
//! 5. **Rekeying**: the guest takes the provider's re-keying lease and its
//!    status moves from `upgrading` to `rekeying`, in one transaction
//!    (`lease.rs`), after which no write that stores the guest or writes
//!    into a conversation with it commits (`db::guest_guard`;
//!    docs/decisions/0040); the guest's WebSocket connections close with
//!    `4003`; and every step of the registry runs once, reading every row
//!    such a write committed. No two guests are re-keyed at once (decision
//!    0040, *Re-keying is serialized*), so no step meets another guest's
//!    refusal; a run that finds the lease held waits a little, then ends
//!    contended ([`rekey`]).
//! 6. **Finishing**: the guest's tombstone is written (what it became,
//!    kept for good: `tombstone.rs`); a claim's reservation becomes the
//!    account, keeping the guest's profile; the guest row is deleted; and
//!    the record is deleted, then the lease given back. Nothing lands under
//!    the guest's name after the pass, so nothing follows it (decision
//!    0040).
//!
//! A record an older release left **settling** (decision 0040, *Moving
//! from the fence*) is given one registry pass, under the lease, and
//! deleted ([`settle`]).
//!
//! A refusal (only before re-keying) is first recorded as the record's
//! stage, then undone: the reservation released, the guest thawed, and the
//! record deleted. A run that finds the refusal recorded only finishes the
//! undoing, so a refused upgrade never completes later.

use re_ofscp_types::Actor;

use super::UpgradeError;
use super::lease::{self, Take};
use super::record::{self, Created, Kind, Record, Refusal, Stage};
use super::rekey::{Rekey, registry};
use super::tombstone;
use crate::AppState;
use crate::accounts::upgrades::Freeze;
use crate::db::DbError;

/// Why a registry pass stopped.
enum PassFailure {
    /// A step's write was refused by a guest's guard
    /// ([`DbError::is_guest_refusal`]).
    Guest(DbError),
    /// Anything else.
    Upgrade(UpgradeError),
}

impl From<DbError> for PassFailure {
    fn from(e: DbError) -> Self {
        Self::Upgrade(e.into())
    }
}

/// What the upgrade of `guest` answers for a pass that stopped with `f`. A
/// step may be refused for a row that names another guest whose upgrade
/// has since finished: the upgrade is resumed later, from a full pass,
/// which reads such a row under its new name. A step is never refused
/// because another guest is re-keying, since only the lease's holder is
/// (decision 0040, *Re-keying is serialized*), so such a refusal is a
/// bug, as is a step refused for this upgrade's own guest (it declares
/// what it does not store).
fn pass_error(guest: &str, f: PassFailure) -> UpgradeError {
    match f {
        PassFailure::Guest(DbError::GuestUpgraded { guest: other, .. }) if other != guest => {
            UpgradeError::Contended
        }
        PassFailure::Guest(e @ DbError::GuestUpgrading(_)) => UpgradeError::Internal(format!(
            "re-keying {guest} under the lease: a step was refused by a guest re-keying: {e}"
        )),
        PassFailure::Guest(e) => UpgradeError::Internal(format!(
            "re-keying {guest}: a step was refused by its own guard: {e}"
        )),
        PassFailure::Upgrade(e) => e,
    }
}

/// A lease operation's error: contention is the upgrade's to retry.
fn lease_error(e: DbError) -> UpgradeError {
    match e {
        DbError::Contended(_) => UpgradeError::Contended,
        e => e.into(),
    }
}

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
                    Err(e @ (UpgradeError::Internal(_) | UpgradeError::Contended)) => {
                        return Err(e);
                    }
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

/// Carry `rec` to its end: `Ok` once the upgrade finished (its record is
/// then deleted), or the error it was refused with (and undone). `Internal`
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
                record::delete(&state.db, &rec.guest).await?;
                // Free already (its holder has neither row nor record):
                // this only tidies it.
                lease::release(&state.db, &rec.guest)
                    .await
                    .map_err(lease_error)?;
                return Ok(());
            }
            Stage::Settling => return settle(state, rec).await,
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

/// Run every step of the registry once: every row it must move committed
/// before re-keying began (docs/decisions/0040).
async fn run_registry(r: &Rekey<'_>) -> Result<(), PassFailure> {
    let guest = r.guest.handle();
    for step in registry() {
        record::touch(&r.state.db, guest, r.state.verifier.now()).await?;
        step.run(r).await.map_err(|e| {
            if e.is_guest_refusal() {
                PassFailure::Guest(e)
            } else {
                PassFailure::Upgrade(UpgradeError::Internal(format!(
                    "re-keying {:?}: {e}",
                    step.tables()
                )))
            }
        })?;
    }
    Ok(())
}

/// Stage 5: take the re-keying lease and begin re-keying (the guest's
/// status `upgrading` → `rekeying`, in one transaction; idempotent on
/// resume), close the guest's connections, then run the registry.
///
/// A lease another guest's re-keying holds is waited for a short while;
/// still held, the guest stays `upgrading` (a take that finds it held
/// moves nothing), and the run ends contended, to be resumed by a retry or
/// the sweeper. A pass that fails steps the guest back and
/// gives the lease back in one transaction, so the next guest's pass is
/// not held up by one that may not resume for a while; the resumed run
/// takes the lease again, from a full pass. The lease stays the guest's
/// through stage 6, until its record is deleted.
async fn rekey(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let r = context(state, rec)?;
    let db = &state.db;
    let now = state.verifier.now();
    let took = match lease::take(db, &rec.guest, now)
        .await
        .map_err(lease_error)?
    {
        // A guest deleted meanwhile: nothing writes under its name, and
        // re-keying only goes forward, holding the lease as its record
        // does (`lease.rs`).
        Take::Gone => lease::take_settling(db, &rec.guest, now)
            .await
            .map_err(lease_error)?,
        took => took,
    };
    if let Take::Held(holder) = took {
        tracing::info!(guest = %rec.guest, %holder, "a guest upgrade waits for another's re-keying");
        return Err(UpgradeError::Contended);
    }
    state.ws.revoke_actor(&r.guest);
    let failure = match run_registry(&r).await {
        Ok(()) => return Ok(()),
        Err(f) => pass_error(&rec.guest, f),
    };
    if let Err(e) = give_back(state, rec).await {
        tracing::warn!(error = %e, guest = %rec.guest, "giving the re-keying lease back failed");
    }
    Err(failure)
}

/// Give the lease back after a pass that failed: the guest steps back to
/// `upgrading` with it, or, with no row, only the lease goes.
async fn give_back(state: &AppState, rec: &Record) -> Result<(), DbError> {
    let now = state.verifier.now();
    lease::step_back(&state.db, &rec.guest, now).await?;
    lease::release(&state.db, &rec.guest).await
}

/// Stage 6. The tombstone comes first, so a write refused by the guest's
/// guard can name what it became from the moment its row is gone
/// (`DbError::GuestUpgraded`).
async fn finish(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let accounts = &state.accounts;
    let now = state.verifier.now();
    tombstone::create(&state.db, &rec.guest, rec.kind, &rec.target, now).await?;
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

/// A record an older release left settling: its one remaining registry
/// pass, under the lease, then its deletion (decision 0040, *Moving from
/// the fence*). The guest is gone by then, so its guard refuses every
/// write naming it, and this pass moves whatever that release let commit
/// before. A lease held by a guest re-keying ends the run contended.
async fn settle(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let r = context(state, rec)?;
    let db = &state.db;
    let now = state.verifier.now();
    if let Take::Held(_) = lease::take_settling(db, &rec.guest, now)
        .await
        .map_err(lease_error)?
    {
        return Err(UpgradeError::Contended);
    }
    let ran = match run_registry(&r).await {
        Ok(()) => record::delete(db, &rec.guest)
            .await
            .map_err(UpgradeError::from),
        Err(f) => Err(pass_error(&rec.guest, f)),
    };
    let released = lease::release(db, &rec.guest).await.map_err(lease_error);
    ran.and(released)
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

/// The record vanished under a run: another run finished it (the guest
/// row is gone) or undid its refusal.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn guest(e: DbError) -> UpgradeError {
        pass_error("guest_b", PassFailure::Guest(e))
    }

    #[test]
    fn a_step_refused_for_another_finished_guest_is_contended() {
        let finished = DbError::GuestUpgraded {
            guest: "guest_a".to_owned(),
            target: "bob".to_owned(),
        };
        assert!(matches!(guest(finished), UpgradeError::Contended));
    }

    #[test]
    fn a_step_refused_by_another_guest_re_keying_is_a_bug() {
        // Only the lease's holder is re-keying (decision 0040).
        let upgrading = DbError::GuestUpgrading("guest_a".to_owned());
        assert!(matches!(guest(upgrading), UpgradeError::Internal(_)));
    }

    #[test]
    fn a_step_refused_by_its_own_guest_is_a_bug() {
        let own = DbError::GuestUpgrading("guest_b".to_owned());
        assert!(matches!(guest(own), UpgradeError::Internal(_)));
        let finished = DbError::GuestUpgraded {
            guest: "guest_b".to_owned(),
            target: "bob".to_owned(),
        };
        assert!(matches!(guest(finished), UpgradeError::Internal(_)));
    }

    #[test]
    fn lease_contention_is_contended() {
        let e = lease_error(DbError::Contended("x".to_owned()));
        assert!(matches!(e, UpgradeError::Contended));
        let e = lease_error(DbError::Query("x".to_owned()));
        assert!(matches!(e, UpgradeError::Internal(_)));
    }
}
