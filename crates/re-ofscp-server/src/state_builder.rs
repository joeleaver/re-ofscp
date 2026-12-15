//! Building an [`AppState`]: the [`AppStateBuilder`], its seams for tests,
//! and the errors [`AppStateBuilder::build`] can return.

use std::sync::Arc;
use std::time::Duration;

use crate::accounts::Accounts;
use crate::admin::{AdminSecrets, Admins};
use crate::db::{Db, DbConfig};
use crate::federation::FederationPolicy;
use crate::federation::store::PolicyStore;
use crate::groups::Groups;
use crate::messages::uploads::{NoUploads, Uploads};
use crate::messages::{MessageTimeline, Messages};
use crate::outbound::{OutboundClient, OutboundConfig};
use crate::privacy::{Contacts, GroupMemberships, Liveness, Relationships};
use crate::profiles::Profiles;
use crate::remote_keys::RemoteKeys;
use crate::replay::ReplayStore;
use crate::replay::ledger::{NonceLedger, RhypeLedger};
use crate::signing::{Clock, KeyResolver, SystemClock, Verifier};
use crate::ws::live::HubFanout;
use crate::ws::{GroupTopics, Hub, Seams, WsConfig};
use crate::{
    AppState, Config, MAX_SKEW_SECS, accounts, blocks, calls, contacts, discover, discovery, dms,
    follows, mail, media, my_groups, notifications, outbound, peers, provider_icon, push,
    read_markers, registrable, upgrade, ws,
};

/// Why [`AppStateBuilder::build`] failed.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("setting up the outbound client: {0}")]
    Outbound(#[from] outbound::BuildError),
    #[error("preparing the discovery document: {0}")]
    Discovery(#[from] discovery::PublishError),
    #[error("setting up the mail transport: {0}")]
    Mail(#[from] mail::BuildError),
    /// The state starts background work (the WebSocket hub's group
    /// follower), so it must be built inside a Tokio runtime.
    #[error("the state must be built inside a Tokio runtime")]
    NoRuntime,
    #[error("setting up the media object store: {0}")]
    Media(#[from] media::s3::S3BuildError),
    #[error("setting up calls: {0}")]
    Calls(#[from] calls::host::SetupError),
}

/// Builds an [`AppState`]. Defaults: the wall clock, local keys from the
/// account store, remote keys fetched through the SSRF-safe outbound client
/// configured from `OUTBOUND_ALLOW_HOSTS`, and the rhypedb-backed replay
/// ledger.
///
/// The federation policy in force is the outbound client's: one built here
/// starts with the policy unknown (federation refused) until
/// [`AppState::load_federation`] reads it.
pub struct AppStateBuilder {
    config: Config,
    keys: Option<Arc<dyn KeyResolver>>,
    remote_keys: Option<Arc<dyn KeyResolver>>,
    outbound: Option<Arc<OutboundClient>>,
    ledger: Option<Arc<dyn NonceLedger>>,
    clock: Arc<dyn Clock>,
    relationships: Relationships,
    group_memberships: Option<Arc<dyn GroupMemberships>>,
    contacts: Option<Arc<dyn Contacts>>,
    liveness: Option<Arc<dyn Liveness>>,
    ws_config: WsConfig,
    ws_seams: Option<Seams>,
    uploads: Option<Arc<dyn Uploads>>,
    media_store: Option<Arc<dyn media::store::ObjectStore>>,
    poster: Option<Option<Arc<dyn media::poster::PosterDecoder>>>,
    group_list_backlog: usize,
    group_edit_rates: crate::groups::edit_rate::EditRates,
    push_pace: push::Pace,
    push_limits: push::queue::Limits,
    push_allow_hosts: Vec<re_ofscp_types::Authority>,
    call_grace: Duration,
    call_ring: Option<Duration>,
    sfu_bind: Option<std::net::SocketAddr>,
    cloudflare_client: Option<outbound::service::ServiceClient>,
    mail_sender: Option<Arc<dyn mail::MailSender>>,
}

impl AppStateBuilder {
    /// Resolve *every* signing key with `keys`, bypassing the account
    /// store (tests).
    #[must_use]
    pub fn keys(mut self, keys: Arc<dyn KeyResolver>) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Resolve remote signers with `remote` (local accounts still come from
    /// the account store).
    #[must_use]
    pub fn remote_keys(mut self, remote: Arc<dyn KeyResolver>) -> Self {
        self.remote_keys = Some(remote);
        self
    }

    /// Make outbound requests (remote key fetches, pushes) through `client`
    /// instead of one built from the configuration (tests trusting a local
    /// certificate authority). Its federation policy becomes the state's.
    #[must_use]
    pub fn outbound(mut self, client: Arc<OutboundClient>) -> Self {
        self.outbound = Some(client);
        self
    }

    /// Persist nonces to `ledger` instead of rhypedb.
    #[must_use]
    pub fn ledger(mut self, ledger: Arc<dyn NonceLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Answer the `sharedGroups` tier and membership listings (§6.1, §6.5)
    /// from `groups` instead of this provider's own groups (tests).
    #[must_use]
    pub fn group_memberships(mut self, groups: Arc<dyn GroupMemberships>) -> Self {
        self.group_memberships = Some(groups);
        self
    }

    /// Answer the `contacts` tier (§6.1) from `contacts` instead of this
    /// provider's own contacts (tests).
    #[must_use]
    pub fn contacts(mut self, contacts: Arc<dyn Contacts>) -> Self {
        self.contacts = Some(contacts);
        self
    }

    /// Derive online/offline (§7.5) from `liveness` instead of this
    /// provider's own WebSocket connections.
    #[must_use]
    pub fn liveness(mut self, liveness: Arc<dyn Liveness>) -> Self {
        self.liveness = Some(liveness);
        self
    }

    /// Use `clock` instead of the wall clock.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Run the WebSocket layer with `config` instead of the defaults.
    #[must_use]
    pub fn ws_config(mut self, config: WsConfig) -> Self {
        self.ws_config = config;
        self
    }

    /// Plug channel access, timelines and messages into the WebSocket
    /// layer instead of the provider's own (channel access from its
    /// groups, the message log) (tests).
    #[must_use]
    pub fn ws_seams(mut self, seams: Seams) -> Self {
        self.ws_seams = Some(seams);
        self
    }

    /// Check message attachments' local media ids against `uploads`, and
    /// record their references there, instead of the provider's own
    /// media (or none, without it) (§5.8).
    #[must_use]
    pub fn uploads(mut self, uploads: Arc<dyn Uploads>) -> Self {
        self.uploads = Some(uploads);
        self
    }

    /// Keep upload bytes in `store` instead of the `MEDIA_S3_*` object
    /// store, turning media on whatever the configuration says (tests).
    #[must_use]
    pub fn media_store(mut self, store: Arc<dyn media::store::ObjectStore>) -> Self {
        self.media_store = Some(store);
        self
    }

    /// Make videos' poster frames with `decoder`, or make none (`None`),
    /// instead of running this process's own executable as the worker
    /// (tests, whose executable is the test harness).
    #[must_use]
    pub fn poster_decoder(
        mut self,
        decoder: Option<Arc<dyn media::poster::PosterDecoder>>,
    ) -> Self {
        self.poster = Some(decoder);
        self
    }

    /// Hold at most `max` distinct hosted-membership changes waiting to
    /// become `groups.updated` (default [`my_groups::events::PENDING_MAX`]).
    /// A change that does not fit closes its member's connections (`1013`,
    /// decision 0018); tests use `0` to force that.
    #[must_use]
    pub fn group_list_backlog(mut self, max: usize) -> Self {
        self.group_list_backlog = max;
        self
    }

    /// Hold each caller to `rates` of group changes (default
    /// [`crate::groups::edit_rate::EditRates::default`]): tests whose subject is
    /// another limit loosen them to reach it at once.
    #[must_use]
    pub fn group_edit_rates(mut self, rates: crate::groups::edit_rate::EditRates) -> Self {
        self.group_edit_rates = rates;
        self
    }

    /// Pace pushes by `pace`, at most `limits` of them waiting, instead of
    /// the defaults (docs/decisions/0024).
    #[must_use]
    pub fn push_bounds(mut self, pace: push::Pace, limits: push::queue::Limits) -> Self {
        self.push_pace = pace;
        self.push_limits = limits;
        self
    }

    /// Push services allowed on internal addresses (tests only: users
    /// choose the endpoints, so `OUTBOUND_ALLOW_HOSTS` does not cover them).
    #[must_use]
    pub fn push_allow_hosts(mut self, hosts: Vec<re_ofscp_types::Authority>) -> Self {
        self.push_allow_hosts = hosts;
        self
    }

    /// Keep a dropped call participant suspended for `grace` instead of
    /// [`calls::DEFAULT_GRACE`] (§9.3; tests).
    #[must_use]
    pub fn call_grace(mut self, grace: Duration) -> Self {
        self.call_grace = grace;
        self
    }

    /// Ring direct calls for `after` instead of the advertised
    /// `ringSeconds` (§9.7; tests). Building fails unless `after` is above
    /// zero and within `ringSeconds`.
    #[must_use]
    pub fn call_ring(mut self, after: Duration) -> Self {
        self.call_ring = Some(after);
        self
    }

    /// Host channel calls in `sfu`, with the forwarding unit's media socket
    /// bound at `bind` (port 0 picks one), when calls are hosted at all,
    /// whether or not `CALLS_SFU_ENABLED` is set. A test seam: it changes
    /// where the unit binds and that it runs, never what discovery says
    /// (docs/decisions/0028, *Delivery*). Nothing in production sets it.
    #[must_use]
    pub fn sfu_topology(mut self, bind: std::net::SocketAddr) -> Self {
        self.sfu_bind = Some(bind);
        self
    }

    /// Reach Cloudflare's TURN API through `client` instead of its real
    /// origin, when the configuration names Cloudflare as the ICE provider
    /// (tests, against a local stand-in; docs/decisions/0028).
    #[must_use]
    pub fn cloudflare_client(mut self, client: outbound::service::ServiceClient) -> Self {
        self.cloudflare_client = Some(client);
        self
    }

    /// Send recovery mail with `sender` instead of the transport the
    /// config names (tests).
    #[must_use]
    pub fn mail_sender(mut self, sender: Arc<dyn mail::MailSender>) -> Self {
        self.mail_sender = Some(sender);
        self
    }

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
        let media_store: Option<Arc<dyn media::store::ObjectStore>> =
            match (self.media_store, &config.media.s3) {
                (Some(store), _) => Some(store),
                (None, Some(s3)) => Some(Arc::new(media::s3::S3Store::new(s3)?)),
                (None, None) => None,
            };
        let upload_limit = media_store
            .as_ref()
            .map(|_| config.media.max_upload_bytes as u64);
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
        let db = Arc::new(Db::new(DbConfig::new(
            config.rhypedb_addr.clone(),
            config.domain.clone(),
        )));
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
            self.clock.clone(),
        ));
        let mail_sender = match self.mail_sender {
            Some(sender) => Some(sender),
            None => match &config.mail {
                Some(mail) => Some(mail::build(
                    mail,
                    registrable::host_of(config.domain.as_str()),
                )?),
                None => None,
            },
        };
        let recovery = Arc::new(accounts::recovery::Recovery::new(
            accounts.clone(),
            mail_sender,
            self.clock.clone(),
        ));
        let discovery = Arc::new(discovery::Discovery::new(
            &config,
            recovery.enabled(),
            upload_limit,
        )?);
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
        let groups = Arc::new(
            Groups::new(config.domain.clone(), db.clone(), self.clock.clone())
                .with_edit_rates(self.group_edit_rates),
        );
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
        let calls_clock = self.clock.clone();
        let dms_clock = self.clock.clone();
        // This binary, run again as a worker, unless told otherwise
        // (docs/decisions/0039).
        let poster = match self.poster {
            Some(poster) => poster,
            None if media_store.is_some() => media::poster::ProcessPoster::this_binary()
                .map(|p| Arc::new(p) as Arc<dyn media::poster::PosterDecoder>),
            None => None,
        };
        let media = media_store.map(|store| {
            Arc::new(media::Media::new(
                config.domain.clone(),
                &config.media,
                store,
                db.clone(),
                self.clock.clone(),
                poster.clone(),
            ))
        });
        if let Some(m) = &media {
            groups.host_media(m.clone());
        }
        let provider_icon = Arc::new(provider_icon::ProviderIcon::new(
            db.clone(),
            media.clone(),
            discovery.clone(),
            self.clock.clone(),
        ));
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
            self.uploads.unwrap_or_else(|| match &media {
                Some(m) => Arc::new(media::HostedUploads::new(m.clone())),
                None => Arc::new(NoUploads),
            }),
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
        let dms = Arc::new(dms::Dms::new(dms::Parts {
            home: config.domain.clone(),
            db: db.clone(),
            accounts: accounts.store.clone(),
            messages: messages.clone(),
            rel: relationships.clone(),
            policy: federation.policy().clone(),
            hub: ws.clone(),
            clock: dms_clock,
        }));
        // Implicit delivery (§7.4 *Real-time*): `dm.message` reaches the
        // recipient's connections without a subscription.
        let pairs: Arc<dyn ws::live::DmPairs> = dms.clone();
        fanout.attach_dms(&pairs);
        // `dmId` subscriptions, their resume, and DM typing (§7.4).
        let topics: Arc<dyn ws::dm_topics::DmTopics> = dms.clone();
        ws.attach_dms(&topics);
        // Becoming contacts is consent (§6.9).
        let consent: Arc<dyn contacts::BecameContacts> = dms.clone();
        contact_book.attach(&consent);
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
            dms.attach_push(push);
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
        let calls = calls::host::host(calls::host::Parts {
            config: &config.calls,
            grace: self.call_grace,
            ring: self.call_ring,
            ring_gate: {
                let gate: Arc<dyn calls::ringing::RingGate> = dms.clone();
                Arc::downgrade(&gate)
            },
            feed: &notifications,
            push: push.as_ref(),
            sfu_bind: self.sfu_bind,
            db: &db,
            cloudflare_client: self.cloudflare_client,
            groups: &groups,
            ws: &ws,
            clock: calls_clock,
            runtime: &runtime,
        })?;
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
            dms.clone(),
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
            recovery,
            admins,
            groups,
            messages,
            verifier,
            discovery,
            provider_icon,
            federation,
            profiles,
            my_groups,
            follows,
            contacts: contact_book,
            dms,
            blocks: block_list,
            dm_settings,
            read_markers,
            notifications,
            push,
            ws,
            upgrades: Arc::new(upgrade::Upgrades::default()),
            media,
            peers: known,
            discover,
            calls,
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
            poster: None,
            group_list_backlog: my_groups::events::PENDING_MAX,
            group_edit_rates: crate::groups::edit_rate::EditRates::default(),
            push_pace: push::Pace::default(),
            push_limits: push::queue::Limits::default(),
            push_allow_hosts: Vec::new(),
            call_grace: calls::DEFAULT_GRACE,
            call_ring: None,
            sfu_bind: None,
            cloudflare_client: None,
            mail_sender: None,
        }
    }
}
