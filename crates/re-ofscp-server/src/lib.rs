//! re-ofscp — an enterprise-grade OFSCP provider.
//!
//! The binary (`src/main.rs`) only wires configuration, logging and shutdown;
//! everything testable lives here.

pub mod accounts;
pub mod admin;
pub mod blocks;
pub mod calls;
pub mod client;
pub mod config;
pub mod contacts;
pub mod cors;
pub mod db;
pub mod discover;
pub mod discovery;
pub mod dms;
pub mod etag;
pub mod federation;
pub mod follows;
pub mod groups;
pub mod guest_provision;
pub mod hosts;
pub mod inflight;
pub mod json_text;
pub mod logpath;
pub mod mail;
pub mod media;
pub mod messages;
pub mod my_groups;
pub mod notifications;
pub mod object_body;
pub mod optional_body;
pub mod origin;
pub mod outbound;
pub mod peers;
pub mod person_name;
pub mod privacy;
pub mod problem;
pub mod profiles;
pub mod provider_icon;
pub mod provider_key;
pub mod push;
pub mod query;
pub mod ratelimit;
pub mod read_markers;
pub mod registrable;
pub mod remote_keys;
pub mod replay;
mod router;
pub mod secret_body;
pub mod shutdown;
pub mod signing;
mod state_builder;
pub mod timefmt;
pub mod upgrade;
pub mod web;
pub mod ws;

use std::sync::Arc;
use std::time::Duration;

pub use config::Config;
pub use problem::Problem;
pub use router::router;
pub use state_builder::{AppStateBuilder, BuildError};

use accounts::Accounts;
use admin::Admins;
use db::{Db, DbError};
use federation::store::PolicyStore;
use groups::Groups;
use messages::Messages;
use profiles::Profiles;
use replay::ledger::LedgerError;
use signing::Verifier;
use ws::Hub;

/// Maximum clock skew accepted on signed requests, in seconds (§4.5 step 3, §8).
pub const MAX_SKEW_SECS: i64 = 300;

/// How often expired nonces are deleted from the persistent ledger.
pub const LEDGER_PURGE_INTERVAL: Duration = Duration::from_secs(60);

/// The first wait between attempts of [`AppState::restore_replay_until_loaded`];
/// it doubles up to [`RESTORE_RETRY_MAX`]. Short, because on jkbase the
/// managed rhypedb starts beside the app and usually listens within a second.
pub const RESTORE_RETRY_MIN: Duration = Duration::from_millis(100);

/// The longest wait between restore attempts.
pub const RESTORE_RETRY_MAX: Duration = Duration::from_secs(2);

/// How often a restore that keeps failing is reported at `WARN` (the
/// attempts in between log at `DEBUG`).
const RESTORE_WARN_EVERY: Duration = Duration::from_secs(30);

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    /// The rhypedb connection pool.
    pub db: Arc<Db>,
    /// Accounts, passwords, bootstrap tokens and device keys.
    pub accounts: Arc<Accounts>,
    /// Password recovery by mail (§4.1.3, docs/decisions/0033): off,
    /// answering `503`, when no mail transport is configured.
    pub recovery: Arc<accounts::recovery::Recovery>,
    /// Admin identity, sessions and the audit log.
    pub admins: Arc<Admins>,
    /// Groups, channels and membership (§5.2, §5.5).
    pub groups: Arc<Groups>,
    /// Channel messages.
    pub messages: Arc<Messages>,
    /// Verifies every signed request, REST and federation alike, against the
    /// one provider-wide replay store.
    pub verifier: Arc<Verifier>,
    /// The discovery document (§3.1), serialized again when its icon
    /// changes.
    pub discovery: Arc<discovery::Discovery>,
    /// The operator's icon (§3.1 `provider.icon`; docs/decisions/0029
    /// *Provider icon*).
    pub provider_icon: Arc<provider_icon::ProviderIcon>,
    /// The federation allow/deny policy (§8 *Authorization*): stored, and
    /// in force in the verifier, the remote key resolver and the outbound
    /// client.
    pub federation: Arc<PolicyStore>,
    /// Profiles, presence and privacy settings (§5.1, §6).
    pub profiles: Arc<Profiles>,
    /// The user's group list: hosted memberships and pointers (§5.7).
    pub my_groups: Arc<my_groups::MyGroups>,
    /// Followed channels (§7.6).
    pub follows: Arc<follows::Follows>,
    /// Contacts (§6.7).
    pub contacts: Arc<contacts::ContactBook>,
    /// Direct messages (§7.4, §6.9).
    pub dms: Arc<dms::Dms>,
    /// Blocks (docs/decisions/0030).
    pub blocks: Arc<blocks::BlockList>,
    /// DM preferences (docs/decisions/0030).
    pub dm_settings: Arc<blocks::DmSettings>,
    /// Read markers and unread counts (§7.7).
    pub read_markers: Arc<read_markers::ReadMarkers>,
    /// The notification feed and its settings (§10.1, §10.2).
    pub notifications: Arc<notifications::Notifications>,
    /// Web Push (§10.3), if `VAPID_PRIVATE_KEY` is set.
    pub push: Option<Arc<push::Push>>,
    /// The WebSocket layer (§7.1): live connections, fan-out, force-close.
    pub ws: Arc<Hub>,
    /// Guest upgrades in flight in this process (§4.8.1).
    pub upgrades: Arc<upgrade::Upgrades>,
    /// Uploads and attachments (§5.8), if an object store is configured.
    pub media: Option<Arc<media::Media>>,
    /// The known-providers list (§8.6): learned from verified remote
    /// signers, curated by admins.
    pub peers: peers::KnownProviders,
    /// The discovery feed (§11.2).
    pub discover: Arc<discover::Discover>,
    /// Calls (§9), when switched on (`CALLS_ENABLED`) with an ICE provider.
    pub calls: Option<Arc<calls::CallHub>>,
}

impl AppState {
    /// Reload every live nonce from the persistent ledger into the replay
    /// store and end its restart warm-up. Call before serving. On error the
    /// warm-up stays in force (signed requests get `503` for one skew window
    /// after startup), which is safe. One attempt: startup uses
    /// [`AppState::restore_replay_until_loaded`], which retries.
    pub async fn restore_replay(&self) -> Result<usize, LedgerError> {
        let now = self.verifier.now();
        let restored = self.verifier.ledger().load(now).await?;
        let store = self.verifier.replay_store();
        // First the previous process's clock: anything it purged as expired
        // must stay expired here, whatever our wall clock reads.
        if let Some(clock) = restored.clock {
            store.raise_clock(clock);
        }
        let count = store.restore(restored.nonces, now);
        store.end_warm_up();
        Ok(count)
    }

    /// [`AppState::restore_replay`], retried until the ledger can be read.
    ///
    /// At startup the database may not be listening yet (on jkbase the
    /// managed rhypedb starts beside the app, about a second after it), so a
    /// single attempt would leave the warm-up in force for a whole skew
    /// window after every restart. Each failure is retried, waiting from
    /// [`RESTORE_RETRY_MIN`] doubling to [`RESTORE_RETRY_MAX`], and the
    /// warm-up ends as soon as a load succeeds, even after serving began:
    /// until then every signed request the warm-up does not refuse is
    /// recorded in memory, and [`replay::ReplayStore::restore`] keeps those
    /// entries, so ending it late is as safe as ending it before serving.
    ///
    /// Returns the number restored, or [`LedgerError::NotPersistent`] at
    /// once for a ledger that persists nothing (its warm-up stays in force
    /// and expires on its own). Logs the outcome.
    pub async fn restore_replay_until_loaded(self) -> Result<usize, LedgerError> {
        let mut wait = RESTORE_RETRY_MIN;
        let mut last_warn: Option<tokio::time::Instant> = None;
        loop {
            match self.restore_replay().await {
                Ok(n) => {
                    tracing::info!(restored = n, "replay store restored from the ledger");
                    return Ok(n);
                }
                Err(LedgerError::NotPersistent) => {
                    tracing::warn!(
                        "replay ledger does not persist; signed requests get 503 for one skew window"
                    );
                    return Err(LedgerError::NotPersistent);
                }
                Err(e) => {
                    let now = tokio::time::Instant::now();
                    if last_warn.is_none_or(|t| now.duration_since(t) >= RESTORE_WARN_EVERY) {
                        last_warn = Some(now);
                        tracing::warn!(
                            error = %e,
                            "replay ledger unavailable; signed requests get 503 until it loads \
                             (at most one skew window after startup)"
                        );
                    } else {
                        tracing::debug!(error = %e, "replay ledger still unavailable; retrying");
                    }
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(RESTORE_RETRY_MAX);
                }
            }
        }
    }

    /// The replay store's background work for the life of the process:
    /// [`AppState::restore_replay_until_loaded`], its outcome sent on
    /// `restored` (startup waits on it before serving), then
    /// [`AppState::purge_ledger_forever`].
    ///
    /// The purge starts only after the restore: the ledger is read in pages
    /// by offset, and rows deleted meanwhile would shift the pages and skip a
    /// live nonce. (The ledger's `@unique` key would still refuse that
    /// nonce's replay, but the in-memory store is meant to hold it too.)
    pub async fn maintain_replay(
        self,
        restored: tokio::sync::oneshot::Sender<Result<usize, LedgerError>>,
    ) {
        let outcome = self.clone().restore_replay_until_loaded().await;
        // Startup may have stopped waiting; the outcome is logged either way.
        let _ = restored.send(outcome);
        self.purge_ledger_forever().await;
    }

    /// Read the stored federation policy and put it in force. Call before
    /// serving; until it succeeds every federation decision fails closed
    /// (`503` inbound, nothing sent outbound).
    pub async fn load_federation(&self) -> Result<(), DbError> {
        self.federation.load().await
    }

    /// Delete expired nonces from the ledger, every
    /// [`LEDGER_PURGE_INTERVAL`], until the task is dropped.
    pub async fn purge_ledger_forever(self) {
        let mut tick = tokio::time::interval(LEDGER_PURGE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            // Purge by the store's clock (never decreasing), which the ledger
            // persists before deleting anything.
            let clock = self.verifier.replay_store().clock(self.verifier.now());
            if let Err(e) = self.verifier.ledger().purge(clock).await {
                tracing::warn!(error = %e, "purging expired nonces failed");
            }
        }
    }
}
