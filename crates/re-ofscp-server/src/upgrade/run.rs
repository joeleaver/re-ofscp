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
//! 5. **Rekeying**: the guest's status moves from `upgrading` to
//!    `rekeying` (a compare-and-set), after which no write that stores the
//!    guest or writes into a conversation with it commits
//!    (`db::guest_guard`; docs/decisions/0040); the guest's WebSocket
//!    connections close with `4003`; and every step of the registry runs
//!    once, reading every row such a write committed. A step refused
//!    because another guest is re-keying at the same moment yields in
//!    handle order ([`rekey`]; decision 0040, *Why two statuses*).
//! 6. **Finishing**: the guest's tombstone is written (what it became,
//!    kept for good: `tombstone.rs`); a claim's reservation becomes the
//!    account, keeping the guest's profile; the guest row is deleted.
//! 7. **Settling**: the registry runs once more, by the sweeper once the
//!    record has been idle for [`super::RESUME_AFTER_SECS`], and the
//!    record is deleted ([`settle`]). Writes that land under the guest's
//!    name later still are re-keyed by the fence (`fence.rs`), which runs
//!    a pass at once ([`settle_pass`]) and leaves the record settling, so
//!    the sweeper runs one more once it is idle again. And however late a
//!    write lands (one whose round trip failed may be applied at any time
//!    after), the guest's watch (`watch.rs`) re-keys it: a pass from the
//!    tombstone ([`watch_pass`]) at growing intervals, for good.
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
use super::tombstone::{self, Tombstone};
use crate::AppState;
use crate::accounts::upgrades::Freeze;
use crate::db::DbError;

/// Passes over the registry while re-keying: one, since every row it must
/// move committed before re-keying began (docs/decisions/0040).
const PASSES: usize = 1;

/// Runs of the registry, in all, while its steps keep being refused by a
/// guest that sorts after this upgrade's (which steps back for this one),
/// before the run ends contended ([`rekey`]).
const YIELD_RUNS: u32 = 6;

/// The pause before the first re-run of a contended registry run; it
/// doubles with each.
const YIELD_PAUSE: Duration = Duration::from_millis(20);

/// Why a registry run stopped.
enum RunFailure {
    /// A step's write was refused by a guest's guard
    /// ([`DbError::is_guest_refusal`]).
    Guest(DbError),
    /// Anything else.
    Upgrade(UpgradeError),
}

impl From<UpgradeError> for RunFailure {
    fn from(e: UpgradeError) -> Self {
        Self::Upgrade(e)
    }
}

impl From<DbError> for RunFailure {
    fn from(e: DbError) -> Self {
        Self::Upgrade(e.into())
    }
}

impl From<RunFailure> for UpgradeError {
    fn from(f: RunFailure) -> Self {
        match f {
            RunFailure::Guest(e) => Self::Internal(format!("re-keying: {e}")),
            RunFailure::Upgrade(e) => e,
        }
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
    context_of(state, rec.kind, &rec.guest, &rec.target)
}

/// The re-keying context of `guest`'s upgrade (`kind`) to `target`.
fn context_of<'a>(
    state: &'a AppState,
    kind: Kind,
    guest: &str,
    target: &str,
) -> Result<Rekey<'a>, UpgradeError> {
    Ok(Rekey {
        state,
        kind,
        guest: actor(state, guest)?,
        target: actor(state, target)?,
    })
}

/// Run every step of the registry `passes` times.
async fn run_registry(r: &Rekey<'_>, passes: usize) -> Result<(), RunFailure> {
    let guest = r.guest.handle();
    for _ in 0..passes {
        for step in registry() {
            record::touch(&r.state.db, guest, r.state.verifier.now()).await?;
            step.run(r).await.map_err(|e| {
                if e.is_guest_refusal() {
                    RunFailure::Guest(e)
                } else {
                    RunFailure::Upgrade(UpgradeError::Internal(format!(
                        "re-keying {:?}: {e}",
                        step.tables()
                    )))
                }
            })?;
        }
    }
    Ok(())
}

/// What a re-keying run refused by a guest's guard does next (decision
/// 0040, *Why two statuses*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Yield {
    /// Run again after a pause: the other guest sorts after this one and
    /// steps back for it, or finished (a re-read finds its rows moved).
    Retry,
    /// Step back from re-keying and end the run contended: the other guest
    /// sorts before this one.
    StepBack,
}

/// What the upgrade of `guest` does when a step was refused by `e`.
fn yield_to(guest: &str, e: &DbError) -> Result<Yield, UpgradeError> {
    match e {
        DbError::GuestUpgrading(other) if other.as_str() > guest => Ok(Yield::Retry),
        DbError::GuestUpgrading(other) if other.as_str() < guest => Ok(Yield::StepBack),
        // A row the step read named a guest whose upgrade has since
        // finished: a fresh pass reads it under the target's name.
        DbError::GuestUpgraded { guest: other, .. } if other != guest => Ok(Yield::Retry),
        // A step refused for this upgrade's own guest declares what it
        // does not store: a bug.
        _ => Err(UpgradeError::Internal(format!(
            "re-keying {guest}: a step was refused by its own guard: {e}"
        ))),
    }
}

/// Stage 5: begin re-keying (the guest's status `upgrading` → `rekeying`,
/// idempotent on resume), close the guest's connections, then run the
/// registry. A step refused because another guest H is re-keying at the
/// same moment ends the run as contended: if H sorts after this guest, the
/// run is retried after a short pause (H steps back for this one); if
/// before, this guest steps back to `upgrading` first, so H's steps can
/// write rows naming it, and the upgrade is resumed later, from a full
/// pass. Of any set of upgrades blocking one another, the one with the
/// smallest handle never steps back, so it finishes.
async fn rekey(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    let r = context(state, rec)?;
    let store = &state.accounts.store;
    let mut pause = YIELD_PAUSE;
    for run in 0..YIELD_RUNS {
        // `false` only for a guest deleted meanwhile: nothing then
        // writes under its name, and re-keying only goes forward.
        store.begin_rekeying(&rec.guest).await?;
        if run == 0 {
            state.ws.revoke_actor(&r.guest);
        }
        let refused = match run_registry(&r, PASSES).await {
            Ok(()) => return Ok(()),
            Err(RunFailure::Guest(e)) => e,
            Err(RunFailure::Upgrade(e)) => return Err(e),
        };
        match yield_to(&rec.guest, &refused)? {
            Yield::Retry => {
                tokio::time::sleep(pause).await;
                pause = pause.saturating_mul(2);
            }
            Yield::StepBack => {
                store.step_back_rekeying(&rec.guest).await?;
                tracing::info!(
                    guest = %rec.guest,
                    error = refused.kind(),
                    "a guest upgrade stepped back for another"
                );
                return Err(UpgradeError::Contended);
            }
        }
    }
    Err(UpgradeError::Contended)
}

/// Stage 6. The tombstone comes first, so the fence can resolve a write
/// that names the guest from the moment its row is gone.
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

/// Stage 7, the sweeper's final pass over a settling record nobody has
/// worked on since `cutoff`: run the registry once more, re-keying what
/// landed under the guest's name since the last pass, and delete the
/// record. Whether it ended: one worked on since `cutoff` (a fence owed it
/// a pass, [`record::owe_pass`]) is left for a later sweep, and so is one
/// owed a pass while this one ran (the delete is conditional on its
/// revision). It waits for nothing: what lands later still is the fence's
/// (docs/decisions/0032, *Writes that land late*).
pub(super) async fn settle(
    state: &AppState,
    rec: &Record,
    cutoff: i64,
) -> Result<bool, UpgradeError> {
    let db = &state.db;
    let Some(fresh) = record::freshness(db, &rec.guest).await? else {
        return Ok(false);
    };
    if fresh.updated_at > cutoff {
        return Ok(false);
    }
    run_registry(&context(state, rec)?, 1).await?;
    record::delete_settled(db, &rec.guest, &fresh.rev).await?;
    Ok(record::get(db, &rec.guest).await?.is_none())
}

/// One registry pass over a settling upgrade, keeping its record: the
/// fence's pass after a write it saw (`fence.rs`).
pub(super) async fn settle_pass(state: &AppState, rec: &Record) -> Result<(), UpgradeError> {
    Ok(run_registry(&context(state, rec)?, 1).await?)
}

/// One registry pass over a finished upgrade, from its tombstone: the
/// watch's pass (`watch.rs`).
pub(super) async fn watch_pass(state: &AppState, t: &Tombstone) -> Result<(), UpgradeError> {
    Ok(run_registry(&context_of(state, t.kind, &t.guest, &t.target)?, 1).await?)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn upgrading(h: &str) -> DbError {
        DbError::GuestUpgrading(h.to_owned())
    }

    #[test]
    fn upgrades_yield_in_handle_order() {
        assert_eq!(
            yield_to("guest_b", &upgrading("guest_c")).ok(),
            Some(Yield::Retry)
        );
        assert_eq!(
            yield_to("guest_b", &upgrading("guest_a")).ok(),
            Some(Yield::StepBack)
        );
        let finished = DbError::GuestUpgraded {
            guest: "guest_a".to_owned(),
            target: "bob".to_owned(),
        };
        assert_eq!(yield_to("guest_b", &finished).ok(), Some(Yield::Retry));
    }

    #[test]
    fn a_step_refused_by_its_own_guest_is_a_bug() {
        assert!(yield_to("guest_b", &upgrading("guest_b")).is_err());
        assert!(yield_to("guest_b", &DbError::Contended("x".to_owned())).is_err());
    }
}
