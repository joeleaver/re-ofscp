//! Web Push (spec §10.3; docs/decisions/0024).
//!
//! - [`vapid`]: the provider's key, from the `VAPID_PRIVATE_KEY` secret.
//!   Without it there is no [`Push`]: no routes, and nothing is queued.
//! - [`routes`], [`request`], [`store`]: subscriptions.
//! - [`queue`], [`lane`]: pushes waiting to be sent. Offering one never
//!   waits.
//! - [`deliver`], [`known`]: sending one to each of its user's subscriptions.
//! - [`removals`]: deleting dead subscriptions, and trying again when that
//!   fails.
//! - [`encrypt`], [`preview`]: what is sent.
//!
//! A [`Job`] names a message and holds nothing of it. What a push says is
//! made just before each send by [`Source::payload`], from what may be read
//! then (security requirements 5 and 7). The notification feed is the
//! source of channel activity (`notifications/push.rs`), direct
//! messages of a DM's push (`dms/push.rs`, kind [`DM_KIND`]), and direct
//! calls of the ring, ring-ended and missed-call pushes (`calls/notices`,
//! kinds [`CALL_KIND`], [`CALL_ENDED_KIND`], [`MISSED_CALL_KIND`]).
//!
//! Endpoints are capability URLs: neither they nor subscriptions' keys
//! appear in any log, error or `Debug` output.

pub mod deliver;
pub mod encrypt;
pub mod known;
pub mod lane;
pub mod preview;
pub mod queue;
pub mod removals;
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
use self::removals::Removals;
use self::request::Endpoint;
use self::store::{MAX_PER_USER, SubscriptionStore};
use self::vapid::VapidKey;
use crate::accounts::store::AccountStore;
use crate::accounts::{Revocation, RevocationListener};
use crate::db::{Db, DbError};
use crate::outbound::{OutboundClient, OutboundError};
use crate::ratelimit::{Limited, RateLimiter};
use crate::signing::Clock;

/// Pushes handled at once by the direct and `message` lanes, each for a
/// different user of its lane ([`Limits::slots`]).
pub const DRAINERS: usize = 16;
/// Pushes handled at once by the call lane, on top of [`DRAINERS`]
/// (`lane.rs`), when [`Limits::slots`] is the default.
pub const CALL_DRAINERS: usize = lane::quarter(DRAINERS);
/// Requests to push services at once: a slot for every subscription of
/// every push being handled, so none waits for one after its checks.
const MAX_IN_FLIGHT: usize = (DRAINERS + CALL_DRAINERS) * MAX_PER_USER;
/// Requests at once to one push service (registrable domain). Most browsers
/// share a few services, so this is far above the federation's cap.
const MAX_IN_FLIGHT_PER_SERVICE: usize = 64;
/// Most time a request gets.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Most users whose rates are tracked.
const RATE_KEYS: usize = 10_000;

/// The [`Job::kind`] of a DM's push (§10.3 `data.type`).
pub const DM_KIND: &str = "dm";

/// The [`Job::kind`] of a ring push (§10.3 `data.type` `call`).
pub const CALL_KIND: &str = "call";
/// The [`Job::kind`] of a ring-ended push (§10.3 `callEnded`).
pub const CALL_ENDED_KIND: &str = "callEnded";
/// The [`Job::kind`] of a missed-call push (§10.3 `missedCall`).
pub const MISSED_CALL_KIND: &str = "missedCall";

/// Whether `kind` is one of a direct call's pushes.
pub fn is_call_kind(kind: &str) -> bool {
    [CALL_KIND, CALL_ENDED_KIND, MISSED_CALL_KIND].contains(&kind)
}

/// One push to make: that `owner` has a new entry of `kind` about a
/// message, (kind [`DM_KIND`]) a new DM in their inbox, or (the
/// [`is_call_kind`] kinds) a direct call ringing them, its ring ending, or
/// a missed call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Whose subscriptions it goes to.
    pub owner: Actor,
    /// The entry's type (§10.1), [`DM_KIND`], or a call push's kind.
    pub kind: &'static str,
    /// The message's log: its channel, or a DM's (or a call's) `dmId`.
    pub channel_id: String,
    /// The channel's group; `""` for a DM or a call (`messages::DM_GROUP`).
    pub group_id: String,
    /// The message, or for a call push the call's id.
    pub message_id: String,
}

impl Job {
    /// Whether no other kind of push may take this one's place in its
    /// user's full line (`queue.rs`): a ring-ended push, without which a
    /// phone that rings goes on ringing.
    pub fn keeps_its_place(&self) -> bool {
        self.kind == CALL_ENDED_KIND
    }

    /// Whether this is the ring-ended push of `ring`'s ring push, and so
    /// worth nothing once that one is dropped.
    pub fn ends(&self, ring: &Job) -> bool {
        self.kind == CALL_ENDED_KIND
            && ring.kind == CALL_KIND
            && self.owner == ring.owner
            && self.channel_id == ring.channel_id
            && self.message_id == ring.message_id
    }
}

/// What [`Source::payload`] returns.
pub type PayloadFuture<'a> = Pin<Box<dyn Future<Output = Option<PushPayload>> + Send + 'a>>;

/// Where pushes' contents come from.
pub trait Source: Send + Sync {
    /// What `job`'s push says if it may be sent now, reading afresh that its
    /// message exists, what it says, and that its user may be told. `None`
    /// (a reason to send nothing) also when that cannot be read.
    fn payload<'a>(&'a self, job: &'a Job) -> PayloadFuture<'a>;

    /// Whether `job` may go to the subscription `subscription`, which
    /// belongs to the device key `key_id`: read just before each attempt,
    /// after every other check, with nothing awaited from it to the
    /// request. Every subscription of the user by default; a ring push
    /// goes only to those whose device key has no live connection, and a
    /// ring-ended push only to those that were sent the ring (§10.3).
    fn admits(&self, _job: &Job, _subscription: &str, _key_id: &str) -> bool {
        true
    }

    /// The push service took `job` for `subscription`.
    fn sent(&self, _job: &Job, _subscription: &str) {}

    /// The `TTL` to send `job` with, in seconds, when not the default.
    fn ttl(&self, _job: &Job) -> Option<u64> {
        None
    }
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
    /// The wait before trying again to delete a dead subscription; it
    /// doubles after each failure ([`removals`]).
    pub removal_retry: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            attempts: 3,
            retry_delay: Duration::from_secs(1),
            deadline: Duration::from_secs(20),
            per_user: (10, 20),
            removal_retry: removals::Bounds::default().first_wait,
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
    /// Dead subscriptions whose deletion failed, tried again.
    removals: Arc<Removals>,
    accounts: AccountStore,
    outbound: OutboundClient,
    clock: Arc<dyn Clock>,
    pace: Pace,
    /// Attached once the feed is built (the feed offers pushes to this, so
    /// it is held weakly).
    source: OnceLock<Weak<dyn Source>>,
    /// The source of DM pushes ([`DM_KIND`]), attached as `source` is.
    dm_source: OnceLock<Weak<dyn Source>>,
    /// The source of direct calls' pushes ([`is_call_kind`]), attached as
    /// `source` is.
    call_source: OnceLock<Weak<dyn Source>>,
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
            let store = Arc::new(SubscriptionStore::new(parts.db));
            let bounds = removals::Bounds {
                first_wait: parts.pace.removal_retry,
                ..removals::Bounds::default()
            };
            Self {
                vapid: parts.vapid,
                contact: parts.contact,
                home: parts.home,
                removals: Removals::new(store.clone(), bounds),
                store,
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
                call_source: OnceLock::new(),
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

    /// Make direct calls' pushes' contents ([`is_call_kind`]) with
    /// `source` from now on. Attached once; a later call changes nothing.
    pub fn attach_calls(&self, source: Weak<dyn Source>) {
        if self.call_source.set(source).is_err() {
            tracing::warn!("web push already has a call source; ignoring another");
        }
    }

    /// The source of `job`'s contents.
    fn source_of(&self, job: &Job) -> Option<Arc<dyn Source>> {
        let slot = if job.kind == DM_KIND {
            &self.dm_source
        } else if is_call_kind(job.kind) {
            &self.call_source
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
    pub fn hold(&self) -> [Hold; 3] {
        self.lanes.hold()
    }

    /// Drop every ring push put off until its user's rest ends, and any
    /// put off from now on, so that [`Self::flush`] waits for none: at
    /// shutdown, where the rings end with the process
    /// ([`queue::Queue::stop_delaying`]).
    pub fn stop_delaying(&self) {
        self.lanes.stop_delaying();
    }

    /// Dead subscriptions being deleted (`removals.rs`).
    pub fn removals(&self) -> &Removals {
        &self.removals
    }

    /// Stop trying again to delete dead subscriptions, at shutdown, after
    /// [`Self::flush`]: their rows are left to the database
    /// ([`Removals::stop`]).
    pub fn stop_removing(&self) {
        self.removals.stop();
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
/// (docs/decisions/0024). Deleting it here is housekeeping, tried again
/// while it fails ([`Removals::revoked`]): what stops its pushes is that
/// every attempt looks the key up.
impl RevocationListener for Push {
    fn revoked(&self, r: &Revocation) {
        let Ok(owner) = Actor::new(&r.handle, self.home.clone()) else {
            return;
        };
        let at = unix_ms(self.clock.now());
        self.removals.revoked(owner, r.key_id.clone(), at);
    }
}
