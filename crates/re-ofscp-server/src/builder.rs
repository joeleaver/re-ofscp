//! [`AppStateBuilder`]: what an [`crate::AppState`] is built from, and the
//! setters that override the defaults (tests, mostly). The build itself is
//! [`AppStateBuilder::build`], in the crate root.

use std::sync::Arc;

use crate::messages::uploads::Uploads;
use crate::outbound::OutboundClient;
use crate::privacy::{Contacts, GroupMemberships, Liveness, Relationships};
use crate::replay::ledger::NonceLedger;
use crate::signing::{Clock, KeyResolver};
use crate::ws::{Seams, WsConfig};
use crate::{Config, mail, media, push};

/// Builds an [`crate::AppState`]. Defaults: the wall clock, local keys from the
/// account store, remote keys fetched through the SSRF-safe outbound client
/// configured from `OUTBOUND_ALLOW_HOSTS`, and the rhypedb-backed replay
/// ledger.
///
/// The federation policy in force is the outbound client's: one built here
/// starts with the policy unknown (federation refused) until
/// [`crate::AppState::load_federation`] reads it.
pub struct AppStateBuilder {
    pub(crate) config: Config,
    pub(crate) keys: Option<Arc<dyn KeyResolver>>,
    pub(crate) remote_keys: Option<Arc<dyn KeyResolver>>,
    pub(crate) outbound: Option<Arc<OutboundClient>>,
    pub(crate) ledger: Option<Arc<dyn NonceLedger>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) relationships: Relationships,
    pub(crate) group_memberships: Option<Arc<dyn GroupMemberships>>,
    pub(crate) contacts: Option<Arc<dyn Contacts>>,
    pub(crate) liveness: Option<Arc<dyn Liveness>>,
    pub(crate) ws_config: WsConfig,
    pub(crate) ws_seams: Option<Seams>,
    pub(crate) uploads: Option<Arc<dyn Uploads>>,
    pub(crate) media_store: Option<Arc<dyn media::store::ObjectStore>>,
    pub(crate) group_list_backlog: usize,
    pub(crate) push_pace: push::Pace,
    pub(crate) push_limits: push::queue::Limits,
    pub(crate) push_allow_hosts: Vec<re_ofscp_types::Authority>,
    pub(crate) mail: Option<Arc<dyn mail::MailSender>>,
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

    /// Check message attachments' local media ids against `uploads`
    /// instead of knowing none (§5.8).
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

    /// Hold at most `max` distinct hosted-membership changes waiting to
    /// become `groups.updated` (default [`crate::my_groups::events::PENDING_MAX`]).
    /// A change that does not fit closes its member's connections (`1013`,
    /// decision 0018); tests use `0` to force that.
    #[must_use]
    pub fn group_list_backlog(mut self, max: usize) -> Self {
        self.group_list_backlog = max;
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

    /// Send mail (recovery tokens) through `sender` instead of the one
    /// `MAIL_TRANSPORT` configures (tests).
    #[must_use]
    pub fn mail(mut self, sender: Arc<dyn mail::MailSender>) -> Self {
        self.mail = Some(sender);
        self
    }
}
