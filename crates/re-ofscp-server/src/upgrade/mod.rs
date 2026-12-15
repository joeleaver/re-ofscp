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
//!   re-key, finish, settle.
//! * `rekey.rs`: the registry of per-table re-keying steps, and the
//!   `steps_*.rs` files that make it up.
//! * `tombstone.rs`: what a finished upgrade leaves, for good.
//! * `actor_fields.rs`: the fields of the covered tables that hold actors,
//!   which debug builds hold every write to (`db::declared`).
//! * `fence.rs`: re-keying writes that land under a guest's name after its
//!   upgrade re-keyed it, once their round trip is over.
//! * `watch.rs`: a pass for every upgraded guest at growing intervals, for
//!   good, for writes the database applies after their round trip failed.
//! * `routes.rs`: the endpoints.

pub mod actor_fields;
mod claim;
mod fence;
mod merge;
pub mod record;
pub mod rekey;
pub mod routes;
mod run;
mod steps_accounts;
mod steps_blocks;
mod steps_content;
mod steps_groups;
mod steps_media;
mod steps_personal;
mod steps_relations;
pub mod tombstone;
mod watch;

use std::time::Duration;

use tokio::sync::OwnedMutexGuard;

use crate::AppState;
use crate::messages::locks::ChannelLocks;
use crate::ratelimit::RateLimiter;

/// How long an upgrade may go unworked before the sweeper resumes it, or
/// runs a settling one's final pass: far longer than one step of a live
/// run, which touches its record before each step. The settling pass is
/// for promptness only: no interval bounds when a write whose round trip
/// failed is applied, and the watch (`watch.rs`) is what re-keys such a
/// write whenever it lands.
pub const RESUME_AFTER_SECS: i64 = 120;

/// How often the sweeper looks for upgrades to resume and watch passes due.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Upgrades the sweeper resumes per pass, and settling passes it runs per
/// pass, apart: settling records never stand in the way of a resume.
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
    /// Re-keying met another guest's upgrade re-keying at the same moment
    /// and yielded to it (docs/decisions/0040, *Why two statuses*): `503`
    /// with `Retry-After`. The upgrade is resumed by a retry, or later by
    /// the sweeper.
    #[error("another guest upgrade is in the way; retry shortly")]
    Contended,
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
            per_guest: RateLimiter::new(MERGES_PER_GUEST.0, MERGES_PER_GUEST.1, 100_000),
        }
    }
}

impl Upgrades {
    /// A turn at upgrading `guest` (its handle): held for a whole run.
    pub(crate) async fn turn(&self, guest: &str) -> OwnedMutexGuard<()> {
        self.turns.lock(guest).await
    }

    /// Resume every upgrade nobody has worked on since `now -
    /// RESUME_AFTER_SECS`, and run the settling pass of every finished one
    /// that has waited that long (`run::settle`), a batch of each at a
    /// time. Unfinished upgrades come first and are read apart from
    /// settling ones, so no number of the latter delays a resume; and each
    /// record taken is touched first, so one that does not end leaves the
    /// window and the next pass reaches the others. Returns how many ended
    /// (finished or refused, or settled).
    pub async fn resume_stale(state: &AppState, now: i64) -> Result<usize, crate::db::DbError> {
        let cutoff = now.saturating_sub(RESUME_AFTER_SECS);
        let mut ended = 0;
        // One attempt per upgrade and sweep: one just finished is settled
        // on a later sweep, once idle.
        let mut seen = std::collections::BTreeSet::new();
        for which in [record::Pending::Unfinished, record::Pending::Settling] {
            for stale in record::stale(&state.db, which, cutoff, SWEEP_BATCH).await? {
                if seen.insert(stale.guest.clone())
                    && Self::resume_one(state, &stale.guest, now, cutoff).await
                {
                    ended += 1;
                }
            }
        }
        Ok(ended)
    }

    /// Resume `guest`'s upgrade, as [`Self::resume_stale`] does (one that
    /// nobody has worked on since `cutoff`): whether it ended.
    async fn resume_one(state: &AppState, guest: &str, now: i64, cutoff: i64) -> bool {
        let _turn = state.upgrades.turn(guest).await;
        // Read again under the turn: a run here may have just ended it.
        let mut rec = match record::get(&state.db, guest).await {
            Ok(Some(rec)) => rec,
            Ok(None) => return false,
            Err(e) => {
                tracing::warn!(error = %e, guest, "reading a guest upgrade failed");
                return false;
            }
        };
        if rec.stage == record::Stage::Settling {
            // Its idleness is checked again before the pass, which touches
            // the record as it goes (`run::settle`).
            return match run::settle(state, &rec, cutoff).await {
                Ok(ended) => ended,
                Err(e) => {
                    tracing::warn!(error = %e, guest, "settling a guest upgrade failed");
                    false
                }
            };
        }
        if let Err(e) = record::touch(&state.db, guest, now).await {
            tracing::warn!(error = %e, guest, "touching a guest upgrade failed");
            return false;
        }
        match run::drive(state, &mut rec).await {
            Ok(()) => true,
            Err(UpgradeError::Internal(e)) => {
                tracing::warn!(error = %e, guest, "resuming a guest upgrade failed");
                false
            }
            // Yielded to another upgrade: resumed on a later sweep.
            Err(UpgradeError::Contended) => false,
            // Refused (and undone) before re-keying began.
            Err(_) => true,
        }
    }

    /// Run [`Self::resume_stale`] and [`Self::watch_due`] now and every
    /// [`SWEEP_INTERVAL`] until the task is dropped: what finishes an
    /// upgrade whose request failed or whose process died, and re-keys
    /// writes that land late. Until it has succeeded once, each sweep
    /// first gives tombstones from before the watch one
    /// ([`Self::watch_unwatched`]).
    pub async fn sweep_forever(state: AppState) {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut backfilled = false;
        loop {
            tick.tick().await;
            let now = state.verifier.now();
            if !backfilled {
                match Self::watch_unwatched(&state, now).await {
                    Ok(n) => {
                        backfilled = true;
                        if n > 0 {
                            tracing::info!(
                                guests = n,
                                "watching upgraded guests from before the watch"
                            );
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "watching older upgraded guests failed"),
                }
            }
            match Self::resume_stale(&state, now).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(upgrades = n, "resumed guest upgrades"),
                Err(e) => tracing::warn!(error = %e, "resuming guest upgrades failed"),
            }
            match Self::watch_due(&state, now).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(guests = n, "watch passes over upgraded guests"),
                Err(e) => tracing::warn!(error = %e, "watching upgraded guests failed"),
            }
        }
    }
}
