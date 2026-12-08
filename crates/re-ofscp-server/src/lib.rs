//! re-ofscp — an enterprise-grade OFSCP provider.
//!
//! The binary (`src/main.rs`) only wires configuration, logging and shutdown;
//! everything testable lives here.

pub mod accounts;
pub mod admin;
pub mod blocks;
mod builder;
pub mod client;
pub mod config;
pub mod contacts;
pub mod cors;
pub mod db;
pub mod discover;
pub mod discovery;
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
pub mod provider_key;
pub mod push;
pub mod query;
pub mod ratelimit;
pub mod read_markers;
pub mod recovery;
pub mod registrable;
pub mod remote_keys;
pub mod replay;
mod router;
pub mod secret_body;
pub mod shutdown;
pub mod signing;
pub mod timefmt;
pub mod ws;

use std::sync::Arc;
use std::time::Duration;

pub use builder::AppStateBuilder;
pub use config::Config;
pub use problem::Problem;
pub use router::router;

use accounts::Accounts;
use admin::{AdminSecrets, Admins};
use db::{Db, DbConfig, DbError};
use federation::FederationPolicy;
use federation::store::PolicyStore;
use groups::Groups;
use messages::uploads::NoUploads;
use messages::{MessageTimeline, Messages};
use outbound::{OutboundClient, OutboundConfig};
use privacy::Relationships;
use profiles::Profiles;
use remote_keys::RemoteKeys;
use replay::ReplayStore;
use replay::ledger::{LedgerError, RhypeLedger};
use signing::{KeyResolver, SystemClock, Verifier};
use ws::live::HubFanout;
use ws::{GroupTopics, Hub, Seams, WsConfig};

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
    /// Admin identity, sessions and the audit log.
    pub admins: Arc<Admins>,
    /// Groups, channels and membership (§5.2, §5.5).
    pub groups: Arc<Groups>,
    /// Channel messages.
    pub messages: Arc<Messages>,
    /// Verifies every signed request, REST and federation alike, against the
    /// one provider-wide replay store.
    pub verifier: Arc<Verifier>,
    /// The discovery document (§3.1), serialized once.
    pub discovery: Arc<discovery::Published>,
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
    /// Uploads and attachments (§5.8), if an object store is configured.
    pub media: Option<Arc<media::Media>>,
    /// The known-providers list (§8.6): learned from verified remote
    /// signers, curated by admins.
    pub peers: peers::KnownProviders,
    /// The discovery feed (§11.2).
    pub discover: Arc<discover::Discover>,
    /// Account recovery (§4.1.3, lost-conn/ofscp#71).
    pub recovery: Arc<recovery::Recovery>,
}

/// Why [`AppStateBuilder::build`] failed.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("setting up the outbound client: {0}")]
    Outbound(#[from] outbound::BuildError),
    #[error("preparing the discovery document: {0}")]
    Discovery(#[from] discovery::PublishError),
    #[error("setting up mail: {0}")]
    Mail(#[from] mail::BuildError),
    /// The state starts background work (the WebSocket hub's group
    /// follower), so it must be built inside a Tokio runtime.
    #[error("the state must be built inside a Tokio runtime")]
    NoRuntime,
    #[error("setting up the media object store: {0}")]
    Media(#[from] media::s3::S3BuildError),
}

impl AppStateBuilder {
    /// Build the state. The replay store starts in its restart warm-up;
    /// [`AppState::restore_replay`] ends it once the ledger is reloaded.
    /// Fails if the outbound HTTP client cannot be set up, the discovery
    /// document cannot be serialized, or it is called outside a Tokio
    /// runtime.
    ///
    /// It starts, on the current runtime, the task that turns group access
    /// changes into WebSocket re-checks (`ws::follow_groups`), so every
    /// state revokes live subscriptions at once; the task ends when the
    /// state is dropped.
    pub fn build(self) -> Result<AppState, BuildError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| BuildError::NoRuntime)?;
        let config = self.config;
        let mailer = match self.mail {
            Some(sender) => Some(sender),
            None => mail::from_config(config.mail.as_ref())?,
        };
        let media_store: Option<Arc<dyn media::store::ObjectStore>> =
            match (self.media_store, &config.media.s3) {
                (Some(store), _) => Some(store),
                (None, Some(s3)) => Some(Arc::new(media::s3::S3Store::new(s3)?)),
                (None, None) => None,
            };
        let upload_limit = media_store
            .as_ref()
            .map(|_| config.media.max_upload_bytes as u64);
        let discovery = Arc::new(discovery::Published::new(
            &config,
            upload_limit,
            mailer.is_some(),
        )?);
        let outbound = match self.outbound {
            Some(client) => client,
            None => Arc::new(OutboundClient::new(&OutboundConfig::new(
                config.outbound_allow_hosts.clone(),
                Arc::new(FederationPolicy::unloaded_for(config.domain.clone())),
            ))?),
        };
        let policy = outbound.policy().clone();
        let remote_keys = self
            .remote_keys
            .unwrap_or_else(|| Arc::new(RemoteKeys::new(outbound.clone(), self.clock.clone())));
        let db = Arc::new(Db::new(DbConfig::new(config.rhypedb_addr.clone())));
        let federation = Arc::new(PolicyStore::new(
            db.clone(),
            policy.clone(),
            config.domain.clone(),
        ));
        let ledger = self
            .ledger
            .unwrap_or_else(|| Arc::new(RhypeLedger::new(db.clone())));
        let replay = Arc::new(ReplayStore::new(
            config.replay,
            MAX_SKEW_SECS,
            self.clock.now().unix_timestamp(),
            config.domain.as_str(),
        ));
        let accounts = Arc::new(Accounts::new(
            config.domain.clone(),
            config.registration.clone(),
            db.clone(),
            remote_keys,
        ));
        let admins = Arc::new(Admins::new(
            config.domain.clone(),
            config.admin_origin.console_origins(),
            db.clone(),
            accounts.passwords.clone(),
            AdminSecrets {
                secret_key: config.admin_secret_key.as_ref().map(|k| k.0),
                setup_token: config.admin_setup_token.as_ref().map(|t| t.0.clone()),
            },
        ));
        let groups = Arc::new(Groups::new(
            config.domain.clone(),
            db.clone(),
            self.clock.clone(),
        ));
        let block_list = Arc::new(blocks::BlockList::new(
            blocks::store::BlockStore::new(db.clone()),
            contacts::store::PairStore::new(db.clone()),
        ));
        let dm_settings = Arc::new(blocks::DmSettings::new(db.clone()));
        let contact_book = Arc::new(contacts::ContactBook::new(
            contacts::store::PairStore::new(db.clone()),
            config.domain.clone(),
            accounts.store.clone(),
            block_list.clone(),
            federation.policy().clone(),
        ));
        let mut relationships = self.relationships;
        relationships.groups = match self.group_memberships {
            Some(g) => g,
            None => groups.clone(),
        };
        relationships.contacts = match self.contacts {
            Some(c) => c,
            None => contact_book.clone(),
        };
        relationships.blocks = block_list.clone();
        relationships.dm_preferences = dm_settings.clone();
        let keys: Arc<dyn KeyResolver> = self.keys.unwrap_or_else(|| accounts.keys.clone());
        let clock = self.clock.clone();
        let push_clock = self.clock.clone();
        let recovery_clock = self.clock.clone();
        let media = media_store.map(|store| {
            Arc::new(media::Media::new(
                config.domain.clone(),
                &config.media,
                store,
                db.clone(),
                self.clock.clone(),
            ))
        });
        // Every remote signer that verifies teaches the list its provider.
        let known = peers::KnownProviders::new(
            db.clone(),
            policy.clone(),
            config.domain.clone(),
            self.clock.clone(),
        );
        let feeds = Arc::new(discover::remote::PeerFeeds::new(
            outbound.clone(),
            known.clone(),
            config.domain.clone(),
            self.clock.clone(),
        ));
        let verifier = Arc::new(
            Verifier::new(
                config.domain.clone(),
                MAX_SKEW_SECS,
                replay,
                ledger,
                keys,
                policy,
                self.clock,
            )
            .with_peers(Arc::new(known.clone())),
        );
        let recovery = Arc::new(recovery::Recovery::start(
            &runtime,
            config.domain.clone(),
            db.clone(),
            accounts.store.clone(),
            mailer,
            recovery_clock,
            config.recovery_mail_workers,
        ));
        let fanout = Arc::new(HubFanout::new(groups.clone()));
        let notifications = notifications::Notifications::new(
            db.clone(),
            groups.clone(),
            accounts.store.clone(),
            block_list.clone(),
        );
        let messages = Arc::new(Messages::new(
            db.clone(),
            groups.clone(),
            self.uploads.unwrap_or_else(|| Arc::new(NoUploads)),
            fanout.clone(),
            notifications.clone(),
            clock,
        ));
        let ws = Arc::new(Hub::new(
            self.ws_config,
            verifier.clone(),
            config.client_ip_header.clone(),
            config.domain.clone(),
            self.ws_seams.unwrap_or_else(|| Seams {
                topics: Arc::new(GroupTopics::new(groups.clone())),
                timeline: Arc::new(MessageTimeline::new(messages.clone())),
                messages: Some(messages.clone()),
            }),
        ));
        fanout.attach(&ws);
        notifications.attach(&ws);
        let push = config.vapid.clone().map(|vapid| {
            push::Push::new(push::Parts {
                vapid,
                contact: config.contact.clone(),
                home: config.domain.clone(),
                db: db.clone(),
                accounts: accounts.store.clone(),
                outbound,
                clock: push_clock,
                pace: self.push_pace,
                limits: self.push_limits,
                allow_hosts: self.push_allow_hosts,
            })
        });
        if let Some(push) = &push {
            notifications.attach_push(push);
            accounts.on_revocation(push.clone());
        }
        accounts.on_revocation(ws.clone());
        // Presence follows every membership change, a group's deletion
        // included, and the disabling of an account (§7.5, §6.1).
        let hub_presence = Arc::new(ws::HubPresence(Arc::downgrade(&ws)));
        accounts.on_revocation(hub_presence.clone());
        groups.on_membership(hub_presence.clone());
        // Subscriptions whose access a group change revokes end at once.
        ws::follow_groups(&runtime, &ws, &groups);
        // Hosted membership changes reach the member's group list (§5.7).
        my_groups::events::follow(&runtime, &ws, &groups, self.group_list_backlog);
        let my_groups = Arc::new(my_groups::MyGroups::new(
            my_groups::store::PointerStore::new(db.clone()),
            groups.clone(),
            ws.clone(),
            federation.policy().clone(),
        ));
        let follows = Arc::new(follows::Follows::new(
            follows::store::FollowStore::new(db.clone()),
            groups.clone(),
            federation.policy().clone(),
        ));
        let read_markers = Arc::new(read_markers::ReadMarkers::new(
            read_markers::store::MarkerStore::new(db.clone()),
            groups.clone(),
            messages.clone(),
            ws.clone(),
        ));
        let discover = Arc::new(discover::Discover::new(
            config.domain.clone(),
            groups.clone(),
            messages.clone(),
            feeds,
        ));
        let liveness = self.liveness.unwrap_or_else(|| ws.clone());
        let profiles = Arc::new(Profiles::new(
            config.domain.clone(),
            db.clone(),
            relationships,
            liveness,
            hub_presence,
        ));
        // Presence commands and the `presence.update` fan-out (§7.5) read
        // and filter presence through the profiles.
        ws.attach_profiles(&profiles);
        // Role and nickname changes send `member.updated` from their own
        // tasks, so a client that goes away cannot stop it. Who of the
        // non-members is told depends on the member's privacy (§5.7).
        groups.on_member_events(Arc::new(ws::HubMemberEvents {
            hub: Arc::downgrade(&ws),
            privacy: profiles.clone(),
        }));
        Ok(AppState {
            config: Arc::new(config),
            db,
            accounts,
            admins,
            groups,
            messages,
            verifier,
            discovery,
            federation,
            profiles,
            my_groups,
            follows,
            contacts: contact_book,
            blocks: block_list,
            dm_settings,
            read_markers,
            notifications,
            push,
            ws,
            media,
            peers: known,
            discover,
            recovery,
        })
    }
}

impl AppState {
    /// Start building state for `config`.
    pub fn builder(config: Config) -> AppStateBuilder {
        AppStateBuilder {
            config,
            keys: None,
            remote_keys: None,
            outbound: None,
            ledger: None,
            clock: Arc::new(SystemClock),
            relationships: Relationships::default(),
            group_memberships: None,
            contacts: None,
            liveness: None,
            ws_config: WsConfig::default(),
            ws_seams: None,
            uploads: None,
            media_store: None,
            group_list_backlog: my_groups::events::PENDING_MAX,
            push_pace: push::Pace::default(),
            push_limits: push::queue::Limits::default(),
            push_allow_hosts: Vec::new(),
            mail: None,
        }
    }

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
