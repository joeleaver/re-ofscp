//! Upgrading a guest (§4.8.1): `POST /api/me/claim` turns the guest into a
//! new full account, `POST /api/me/merge` folds it into an existing one.
//! The design is docs/decisions/0032.
//!
//! rhypedb has no transactions across objects, and an upgrade re-keys rows
//! in many tables, so an upgrade is a small durable state machine
//! (`record.rs`): a `GuestUpgrade` row, `@unique` per guest, says what it
//! does and how far it got. Each stage is idempotent, so a request that
//! fails or a process that dies part-way leaves a row that a retry, or the
//! sweeper ([`Upgrades::sweep_forever`]), carries to the end.
//!
//! * `claim.rs`, `merge.rs`: the requests and their order of checks.
//! * `run.rs`: the stages: freeze the guest, reserve and redeem (a claim),
//!   re-key, finish.
//! * `rekey.rs`: the registry of per-table re-keying steps, and the
//!   `steps_*.rs` files that make it up.
//! * `routes.rs`: the endpoints.

mod claim;
mod merge;
pub mod record;
pub mod rekey;
pub mod routes;
mod run;
mod steps_accounts;
mod steps_content;
mod steps_groups;
mod steps_personal;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;

use crate::AppState;
use crate::accounts::GuestBinding;
use crate::messages::locks::ChannelLocks;
use crate::ratelimit::RateLimiter;
use crate::signing::in_flight::InFlight;

/// Whether a guest whose `expiresAt` has passed, but which the sweeper has
/// not yet revoked, may still claim or merge. §4.8.1 does not say, and the
/// question is open upstream (docs/decisions/0031, 0032): until it is
/// settled such a guest is refused with `403` `forbidden`, as it can no
/// longer join a group either (§4.8). This constant is the one seam that
/// decides it.
pub const EXPIRED_GUESTS_MAY_UPGRADE: bool = false;

/// Whether the guest `binding` may claim or merge at `now`
/// ([`EXPIRED_GUESTS_MAY_UPGRADE`]).
pub fn may_upgrade(binding: &GuestBinding, now: i64) -> bool {
    EXPIRED_GUESTS_MAY_UPGRADE || !binding.expired(now)
}

/// How long an upgrade may go unworked before the sweeper resumes it: far
/// longer than one step of a live run, which touches its record before
/// each step.
pub const RESUME_AFTER_SECS: i64 = 120;

/// How often the sweeper looks for upgrades to resume.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Upgrades the sweeper resumes per pass.
const SWEEP_BATCH: usize = 20;

/// Why an upgrade was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpgradeError {
    /// Registration is closed (a claim): `403 registration_closed`.
    #[error("registration is closed")]
    Closed,
    /// A claim without a usable account invite: `403 invite_required`.
    #[error("a usable account invite is required")]
    InviteRequired,
    /// An invalid handle, password or display name: `400`.
    #[error("{0}")]
    Invalid(String),
    /// The caller is not a guest: `409`.
    #[error("only a guest account can be claimed or merged")]
    NotGuest,
    /// The guest is past its `expiresAt`: `403`
    /// ([`EXPIRED_GUESTS_MAY_UPGRADE`]).
    #[error("this guest account has expired")]
    Expired,
    /// A merge into the caller itself: `409`.
    #[error("a guest cannot be merged into itself")]
    SameAccount,
    /// A merge whose target's handle and password do not authenticate:
    /// `401`, whatever the reason.
    #[error("invalid handle or password")]
    Unauthorized,
    /// The claimed handle is taken: `409`.
    #[error("that handle is already registered")]
    HandleTaken,
    /// Another upgrade of this guest is in flight: `409`.
    #[error("another upgrade of this guest is in progress")]
    InProgress,
    /// The guest was revoked while it was being upgraded: `403`.
    #[error("this guest account has been revoked")]
    Revoked,
    /// Too many failed merges for the target: `429` after this many seconds.
    #[error("too many attempts")]
    Limited(u64),
    /// Password hashing is saturated: `503`.
    #[error("password hashing is saturated")]
    Busy,
    /// Storage failed: `500`. The upgrade, if it began, is resumed later.
    #[error("guest upgrade failed: {0}")]
    Internal(String),
}

impl From<crate::db::DbError> for UpgradeError {
    fn from(e: crate::db::DbError) -> Self {
        Self::Internal(e.to_string())
    }
}

impl From<crate::accounts::StoreError> for UpgradeError {
    fn from(e: crate::accounts::StoreError) -> Self {
        match e {
            crate::accounts::StoreError::HandleTaken => Self::HandleTaken,
            crate::accounts::StoreError::Db(e) => e.into(),
        }
    }
}

impl From<crate::accounts::PasswordError> for UpgradeError {
    fn from(e: crate::accounts::PasswordError) -> Self {
        match e {
            crate::accounts::PasswordError::Length => Self::Invalid(e.to_string()),
            crate::accounts::PasswordError::Busy => Self::Busy,
            crate::accounts::PasswordError::Internal(m) => Self::Internal(m),
        }
    }
}

/// Guest upgrades in this process: one run per guest at a time.
#[derive(Debug)]
pub struct Upgrades {
    turns: ChannelLocks,
    /// Guests' signed requests being handled, which an upgrade waits for
    /// before its last pass (`run::settle`).
    in_flight: Arc<InFlight>,
    /// Merge attempts per guest actor: what keeps one guest from trying
    /// passwords against many handles (the per-handle backoff cannot).
    pub per_guest: RateLimiter,
}

/// Merge attempts a guest may make at once, then per minute.
const MERGES_PER_GUEST: (u32, u32) = (5, 5);

impl Default for Upgrades {
    fn default() -> Self {
        Self {
            turns: ChannelLocks::default(),
            in_flight: Arc::default(),
            per_guest: RateLimiter::new(MERGES_PER_GUEST.0, MERGES_PER_GUEST.1, 100_000),
        }
    }
}

impl Upgrades {
    /// A turn at upgrading `guest` (its handle): held for a whole run.
    pub(crate) async fn turn(&self, guest: &str) -> OwnedMutexGuard<()> {
        self.turns.lock(guest).await
    }

    /// The guests' signed requests being handled: the signature layer
    /// counts them here.
    pub fn in_flight(&self) -> &Arc<InFlight> {
        &self.in_flight
    }

    /// Resume every upgrade nobody has worked on since `now -
    /// RESUME_AFTER_SECS`, a batch at a time, and settle every finished one
    /// that has waited that long (`run::settle`). Returns how many ended
    /// (their records are gone, or settling).
    pub async fn resume_stale(state: &AppState, now: i64) -> Result<usize, crate::db::DbError> {
        let cutoff = now.saturating_sub(RESUME_AFTER_SECS);
        let mut ended = 0;
        for stale in record::stale(&state.db, cutoff, SWEEP_BATCH).await? {
            let _turn = state.upgrades.turn(&stale.guest).await;
            // Read again under the turn: a run here may have just ended it.
            let Some(mut rec) = record::get(&state.db, &stale.guest).await? else {
                continue;
            };
            if rec.stage == record::Stage::Settling {
                match run::settle(state, &rec).await {
                    Ok(true) => ended += 1,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, guest = %rec.guest, "settling a guest upgrade failed");
                    }
                }
                continue;
            }
            match run::drive(state, &mut rec).await {
                Ok(()) => ended += 1,
                Err(UpgradeError::Internal(e)) => {
                    tracing::warn!(error = %e, guest = %rec.guest, "resuming a guest upgrade failed");
                }
                // Refused (and undone) before re-keying began.
                Err(_) => ended += 1,
            }
        }
        Ok(ended)
    }

    /// Run [`Self::resume_stale`] now and every [`SWEEP_INTERVAL`] until
    /// the task is dropped: what finishes an upgrade whose request failed
    /// or whose process died.
    pub async fn sweep_forever(state: AppState) {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match Self::resume_stale(&state, state.verifier.now()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(upgrades = n, "resumed guest upgrades"),
                Err(e) => tracing::warn!(error = %e, "resuming guest upgrades failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_guest_may_not_upgrade_by_default() {
        let b = GuestBinding {
            group_id: Some("grp_1".to_owned()),
            expires_at: Some(100),
        };
        assert!(may_upgrade(&b, 99));
        assert_eq!(may_upgrade(&b, 100), EXPIRED_GUESTS_MAY_UPGRADE);
        let forever = GuestBinding {
            group_id: None,
            expires_at: None,
        };
        assert!(may_upgrade(&forever, i64::MAX));
    }
}
