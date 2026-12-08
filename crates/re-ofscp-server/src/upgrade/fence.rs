//! The fence: re-keying writes that land under a guest's name after its
//! upgrade re-keyed it (docs/decisions/0032, *Writes that land late*).
//!
//! A request or job that verified as the guest, or read a row naming it,
//! before the freeze can still write a row naming the guest after both
//! passes, or after the guest is gone. Every write that stores an actor
//! declares it ([`crate::db::Ql::actor`]), and the database notes the guest
//! actors of each write once it is over ([`crate::db::named`]). The fence
//! takes those notes and looks each guest up: one with an upgrade in
//! flight, or a tombstone, is re-keyed again, under its turn, after the
//! write. So whatever lands late resolves to the account the guest became,
//! however long the work that wrote it took; nothing waits for a queue to
//! drain or a connection to close.

use std::collections::BTreeSet;
use std::time::Duration;

use re_ofscp_types::Actor;

use super::record::{self, Created, Record, Stage};
use super::{UpgradeError, Upgrades, run, tombstone};
use crate::AppState;
use crate::db::DbError;

/// Notes the fence looks up at once.
const BATCH: usize = 100;

/// The pause after a failed round before the fence tries again.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The local guests' handles among `names` (canonical actors or local
/// handles): a remote actor's handle is never a local guest's, whatever it
/// looks like (security requirement 1).
fn local_guests(state: &AppState, names: &[String]) -> Vec<String> {
    let domain = &state.accounts.domain;
    let mut out = BTreeSet::new();
    for n in names {
        if !n.contains('@') {
            out.insert(n.clone());
        } else if let Ok(a) = Actor::parse_canonical(n)
            && a.is_local_to(domain)
        {
            out.insert(a.handle().to_owned());
        }
    }
    out.into_iter().collect()
}

impl Upgrades {
    /// Fence every guest noted so far: each one with an upgrade in flight
    /// or a tombstone gets a registry pass after the write that named it.
    /// Returns how many guests were re-keyed. On a failure, what was not
    /// handled is put back for the next round.
    pub async fn fence_pending(state: &AppState) -> Result<usize, UpgradeError> {
        let named = state.db.named().clone();
        let mut fenced = 0;
        loop {
            let batch = named.take(BATCH);
            if batch.is_empty() {
                return Ok(fenced);
            }
            let guests = local_guests(state, &batch);
            let found = match upgraded(state, &guests).await {
                Ok(found) => found,
                Err(e) => {
                    named.put_back(batch);
                    return Err(e.into());
                }
            };
            let mut failed = Vec::new();
            let mut error = None;
            for guest in found {
                match resettle(state, &guest).await {
                    Ok(()) => fenced += 1,
                    Err(e) => {
                        failed.push(guest);
                        error = Some(e);
                    }
                }
            }
            if let Some(e) = error {
                named.put_back(failed);
                return Err(e);
            }
        }
    }

    /// Run [`Self::fence_pending`] whenever a guest is noted, until the
    /// task is dropped.
    pub async fn fence_forever(state: AppState) {
        let named = state.db.named().clone();
        loop {
            named.added().await;
            match Self::fence_pending(&state).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(guests = n, "re-keyed late writes of upgraded guests"),
                Err(e) => {
                    tracing::warn!(error = %e, "fencing late writes of upgraded guests failed");
                    tokio::time::sleep(RETRY_AFTER).await;
                }
            }
        }
    }
}

/// Which of `guests` have an upgrade in flight or a tombstone.
async fn upgraded(state: &AppState, guests: &[String]) -> Result<Vec<String>, DbError> {
    if guests.is_empty() {
        return Ok(Vec::new());
    }
    let mut found: BTreeSet<String> = record::find_many(&state.db, guests)
        .await?
        .into_iter()
        .map(|r| r.guest)
        .collect();
    found.extend(
        tombstone::find_many(&state.db, guests)
            .await?
            .into_iter()
            .map(|t| t.guest),
    );
    Ok(found.into_iter().collect())
}

/// Re-key `guest` once more, under its turn, so after any write that named
/// it before now. An upgrade in flight is driven on (its passes come after
/// the write); a settling one is settled now; a finished one is given a
/// settling record first, so a crash mid-pass leaves it to the sweeper.
async fn resettle(state: &AppState, guest: &str) -> Result<(), UpgradeError> {
    let _turn = state.upgrades.turn(guest).await;
    let db = &state.db;
    let mut rec = match record::get(db, guest).await? {
        Some(rec) => rec,
        None => {
            // Refused and undone meanwhile: the guest is a guest again,
            // and the write names it rightly.
            let Some(t) = tombstone::find(db, guest).await? else {
                return Ok(());
            };
            let fresh = Record {
                guest: t.guest,
                kind: t.kind,
                target: t.target,
                stage: Stage::Settling,
                password_hash: String::new(),
                display_name: None,
                invite_hash: None,
            };
            match record::create(db, &fresh, state.verifier.now()).await? {
                Created::New => fresh,
                Created::Existing(e) => e,
            }
        }
    };
    if rec.stage == Stage::Settling {
        return run::settle(state, &rec).await;
    }
    match run::drive(state, &mut rec).await {
        Err(UpgradeError::Internal(m)) => Err(UpgradeError::Internal(m)),
        // Finished (settling: its passes ran after the write), or refused
        // and undone.
        _ => Ok(()),
    }
}
