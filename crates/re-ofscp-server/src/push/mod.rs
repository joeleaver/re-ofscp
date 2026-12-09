//! Web Push (spec §10.3; docs/decisions/0024).
//!
//! - [`vapid`]: the provider's key, from the `VAPID_PRIVATE_KEY` secret.
//!   Without it there is no [`Push`]: no routes, and nothing is queued.
//! - [`routes`], [`request`], [`store`]: subscriptions.
//! - [`queue`], [`lane`]: pushes waiting to be sent. Offering one never
//!   waits.
//! - [`deliver`], [`known`]: sending one to each of its user's subscriptions.
//! - [`encrypt`], [`preview`]: what is sent.
//!
//! A [`Job`] names a message and holds nothing of it. What a push says is
//! made just before each send by [`Source::payload`], from what may be read
//! then (security requirements 5 and 7). The notification feed is the
//! source of channel activity (`notifications/push.rs`), and direct
//! messages of a DM's push (`dms/push.rs`, kind [`DM_KIND`]).
//!
//! Endpoints are capability URLs: neither they nor subscriptions' keys
//! appear in any log, error or `Debug` output.

pub mod deliver;
pub mod encrypt;
pub mod known;
pub mod lane;
pub mod preview;
pub mod queue;
pub mod request;
pub mod routes;
pub mod store;
pub mod vapid;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use ofscp_core::wire::PushPayload;
use ofscp_core::{Actor, Authority};
use tokio::time::Instant;

use self::encrypt::Recipient;
use self::known::Nobody;
use self::lane::Lanes;
use self::queue::{Hold, Limits, Run};
use self::request::Endpoint;
use self::store::{MAX_PER_USER, SubscriptionStore, class};
use self::vapid::VapidKey;
use crate::accounts::store::AccountStore;
use crate::accounts::{Revocation, RevocationListener};
use crate::db::{Db, DbError};
use crate::outbound::{OutboundClient, OutboundError};
use crate::ratelimit::{Limited, RateLimiter};
use crate::signing::Clock;

/// Pushes handled at once, each for a different user of its lane.
pub const DRAINERS: usize = 16;
/// Requests to push services at once: a slot for every subscription of
/// every push being handled, so none waits for one after its checks.
const MAX_IN_FLIGHT: usize = DRAINERS * MAX_PER_USER;
/// Requests at once to one push service (registrable domain). Most browsers
/// share a few services, so this is far above the federation's cap.
const MAX_IN_FLIGHT_PER_SERVICE: usize = 64;
/// Most time a request gets.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Most users whose rates are tracked.
const RATE_KEYS: usize = 10_000;

/// The [`Job::kind`] of a DM's push (§10.3 `data.type`).
pub const DM_KIND: &str = "dm";

/// One push to make: that `owner` has a new entry of `kind` about a
/// message, or (kind [`DM_KIND`]) a new DM in their inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Whose subscriptions it goes to.
    pub owner: Actor,
    /// The entry's type (§10.1), or [`DM_KIND`].
    pub kind: &'static str,
    /// The message's log: its channel, or a DM's `dmId`.
    pub channel_id: String,
    /// The channel's group; `""` for a DM (`messages::DM_GROUP`).
    pub group_id: String,
    /// The message.
    pub message_id: String,
}

/// What [`Source::payload`] returns.
pub type PayloadFuture<'a> = Pin<Box<dyn Future<Output = Option<PushPayload>> + Send + 'a>>;

/// Where pushes' contents come from.
pub trait Source: Send + Sync {
    /// What `job`'s push says if it may be sent now, reading afresh that its
    /// message exists, what it says, and that its user may be told. `None`
    /// (a reason to send nothing) also when that cannot be read.
    fn payload<'a>(&'a self, job: &'a Job) -> PayloadFuture<'a>;
}

/// How often pushes are sent and tried.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// Attempts per subscription.
    pub attempts: u32,
    /// The wait before the second attempt; it triples after each.
    pub retry_delay: Duration,
    /// No attempt starts that could not finish within this of the first.
    pub deadline: Duration,
    /// Pushes of one lane a user gets at once, and per minute after that.
    pub per_user: (u32, u32),
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            attempts: 3,
            retry_delay: Duration::from_secs(1),
            deadline: Duration::from_secs(20),
            per_user: (10, 20),
        }
    }
}

/// What [`Push`] is built from.
pub struct Parts {
    /// Our key.
    pub vapid: Arc<VapidKey>,
    /// Whom a push service may contact about us (RFC 8292 `sub`).
    pub contact: String,
    /// Our own authority.
    pub home: Authority,
    /// Where subscriptions are stored.
    pub db: Arc<Db>,
    /// The accounts whose device keys subscribe.
    pub accounts: AccountStore,
    /// The guarded client requests go through, with slots of their own.
    pub outbound: Arc<OutboundClient>,
    /// Push services that may be on internal addresses. None but in tests:
    /// users choose the endpoints.
    pub allow_hosts: Vec<Authority>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// How pushes are paced.
    pub pace: Pace,
    /// The queue's bounds.
    pub limits: Limits,
}

/// `t` in unix milliseconds.
fn unix_ms(t: time::OffsetDateTime) -> i64 {
    t.unix_timestamp() * 1000 + i64::from(t.millisecond())
}

/// Why a subscription was refused.
#[derive(thiserror::Error)]
pub enum SubscribeError {
    /// The federation policy denies the endpoint's host (`403` `federation_denied`).
    #[error("this provider's policy denies the endpoint's host")]
    Denied,
    /// The policy is not loaded yet (`503`).
    #[error("this provider's federation policy is not loaded yet")]
    PolicyUnknown,
    /// We would never connect there (`400`).
    #[error("endpoint's host is not a public push service")]
    Refused,
    /// It is another user's, and the caller does not have its secret (`409`).
    #[error("the endpoint is bound to another user")]
    Taken,
    /// The user subscribes too often (`429`).
    #[error("too many subscriptions")]
    Limited(Limited),
    /// The database failed (`500`).
    #[error("{}", store::class(.0))]
    Db(#[from] DbError),
}

/// Its text: a database error's own could repeat stored values.
impl std::fmt::Debug for SubscribeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Web Push.
pub struct Push {
    vapid: Arc<VapidKey>,
    contact: String,
    home: Authority,
    store: Arc<SubscriptionStore>,
    accounts: AccountStore,
    outbound: OutboundClient,
    clock: Arc<dyn Clock>,
    pace: Pace,
    /// Attached once the feed is built (the feed offers pushes to this, so
    /// it is held weakly).
    source: OnceLock<Weak<dyn Source>>,
    /// The source of DM pushes ([`DM_KIND`]), attached as `source` is.
    dm_source: OnceLock<Weak<dyn Source>>,
    lanes: Lanes,
    nobody: Nobody,
    subscribes: RateLimiter,
}

impl std::fmt::Debug for Push {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Push")
            .field("vapid", &self.vapid)
            .field("unfinished", &self.lanes.unfinished())
            .finish_non_exhaustive()
    }
}

impl Push {
    /// The stored subscriptions.
    pub fn subscriptions(&self) -> &Arc<SubscriptionStore> {
        &self.store
    }

    /// Web Push made of `parts`.
    pub fn new(parts: Parts) -> Arc<Self> {
        Arc::new_cyclic(|this: &Weak<Self>| {
            // The queue's turns reach this weakly: it owns them.
            let this = this.clone();
            let run: Run = Arc::new(move |job: Job| {
                let this = this.clone();
                Box::pin(async move {
                    if let Some(push) = this.upgrade() {
                        push.deliver(job).await;
                    }
                })
            });
            Self {
                vapid: parts.vapid,
                contact: parts.contact,
                home: parts.home,
                store: Arc::new(SubscriptionStore::new(parts.db)),
                accounts: parts.accounts,
                outbound: parts.outbound.for_user_hosts(
                    &parts.allow_hosts,
                    (MAX_IN_FLIGHT, MAX_IN_FLIGHT_PER_SERVICE),
                    REQUEST_TIMEOUT,
                ),
                clock: parts.clock,
                pace: parts.pace,
                source: OnceLock::new(),
                dm_source: OnceLock::new(),
                lanes: Lanes::new(&run, parts.limits, &parts.pace),
                nobody: Nobody::default(),
                subscribes: RateLimiter::new(20, 20, RATE_KEYS),
            }
        })
    }

    /// Make pushes' contents with `source` from now on. Attached once; a
    /// later call changes nothing.
    pub fn attach(&self, source: Weak<dyn Source>) {
        if self.source.set(source).is_err() {
            tracing::warn!("web push already has a source; ignoring another");
        }
    }

    /// Make DM pushes' contents ([`DM_KIND`]) with `source` from now on.
    /// Attached once; a later call changes nothing.
    pub fn attach_dms(&self, source: Weak<dyn Source>) {
        if self.dm_source.set(source).is_err() {
            tracing::warn!("web push already has a DM source; ignoring another");
        }
    }

    /// The source of `job`'s contents.
    fn source_of(&self, job: &Job) -> Option<Arc<dyn Source>> {
        let slot = if job.kind == DM_KIND {
            &self.dm_source
        } else {
            &self.source
        };
        slot.get().and_then(Weak::upgrade)
    }

    /// The key browsers subscribe with (§10.3).
    pub fn public_key(&self) -> &str {
        self.vapid.public_key()
    }

    /// Push `job` to its user, later and if there is room for it. Never
    /// waits, and cannot fail.
    pub fn offer(&self, job: Job) {
        if !self.nobody.contains(&job.owner.to_string(), Instant::now()) {
            self.lanes.of(&job).queue.offer(job);
        }
    }

    /// Pushes queued or being sent.
    pub fn unfinished(&self) -> usize {
        self.lanes.unfinished()
    }

    /// Start no push until the returned [`Hold`]s are dropped (tests).
    pub fn hold(&self) -> [Hold; 2] {
        self.lanes.hold()
    }

    /// Wait until every push offered so far has been sent or given up on.
    pub async fn flush(&self) {
        self.lanes.flush().await;
    }

    /// `POST /api/push/subscribe`, signed by `actor` with their device key
    /// `key_id`: the subscription's id.
    pub async fn subscribe(
        &self,
        actor: &Actor,
        key_id: &str,
        endpoint: &Endpoint,
        keys: &Recipient,
    ) -> Result<String, SubscribeError> {
        // A push to ourselves would be a request from us to us.
        if *endpoint.authority() == self.home {
            return Err(SubscribeError::Refused);
        }
        self.outbound
            .url(endpoint.authority(), endpoint.path())
            .map_err(|_| SubscribeError::Refused)?;
        self.outbound
            .target(endpoint.authority(), endpoint.path())
            .map_err(|e| match e {
                OutboundError::Denied(_) => SubscribeError::Denied,
                OutboundError::PolicyUnknown => SubscribeError::PolicyUnknown,
                _ => SubscribeError::Refused,
            })?;
        let now = self.clock.now();
        self.subscribes
            .check(&actor.to_string(), now.unix_timestamp())
            .map_err(SubscribeError::Limited)?;
        // Also if this fails or its client goes away: the write may happen
        // all the same.
        let told = self.nobody.told_on_drop(actor.to_string());
        let bound = self
            .store
            .subscribe(
                (actor, key_id),
                endpoint,
                keys,
                self.public_key(),
                unix_ms(now),
            )
            .await?;
        bound.ok_or_else(|| {
            told.withdraw();
            SubscribeError::Taken
        })
    }

    /// `POST /api/push/unsubscribe`: remove `actor`'s subscription of
    /// `endpoint`, if there is one.
    pub async fn unsubscribe(
        &self,
        actor: &Actor,
        endpoint: &Endpoint,
    ) -> Result<(), SubscribeError> {
        Ok(self.store.unsubscribe(actor, endpoint).await?)
    }
}

/// A subscription ends with the device key it was made with
/// (docs/decisions/0024). Deleting it here is housekeeping, and may fail:
/// what stops its pushes is that every attempt looks the key up.
impl RevocationListener for Push {
    fn revoked(&self, r: &Revocation) {
        let Ok(owner) = Actor::new(&r.handle, self.home.clone()) else {
            return;
        };
        let (store, key_id) = (self.store.clone(), r.key_id.clone());
        tokio::spawn(async move {
            if let Err(e) = store.delete_by_key(&owner, key_id.as_deref()).await {
                tracing::warn!(
                    error = class(&e),
                    "deleting a revoked key's push subscriptions failed"
                );
            }
        });
    }
}
