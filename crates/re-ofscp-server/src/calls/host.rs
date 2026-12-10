//! Turning calls on for a provider (§9.1; 0028, *Delivery*).
//!
//! A provider hosts calls once the operator switches them on
//! (`CALLS_ENABLED`) and an ICE provider is configured: then
//! [`host`] builds the call machine and its async shell, and plugs them
//! into the groups layer (call channels, `callLimit`, the live `call`
//! summary), the WebSocket hub (the `call.*` commands, disconnects, the
//! `call.ring` at authentication), the access follower and the DM layer
//! (who may ring whom, §9.7), and the notification feed and Web Push (the
//! ring's pushes and `missedCall` entries, §10). Otherwise nothing is built and every call
//! surface keeps answering as a provider without `capabilities.calls`.
//! With the forwarding unit switched on too (`CALLS_SFU_ENABLED`), it
//! binds its media socket and channel calls are hosted in `sfu` (0028,
//! *Delivery*, stage 4b).

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ofscp_core::wire::TopologyCaps;
use tokio::runtime::Handle;

use super::config::{CallsConfig, MESH_CAPS, RING_SECONDS};
use super::hub::CallHub;
use super::ice::{IceProvider, IceSetupError};
use super::live::CallBook;
use super::notices::{NoticeParts, RingNotices};
use super::ringing::RingGate;
use super::sfu::{Capacity, SfuListen};
use super::sfu_capacity::MeterStore;
use super::{Policy, PolicyError, follow};
use crate::db::Db;
use crate::groups::Groups;
use crate::notifications::Notifications;
use crate::outbound::service::ServiceClient;
use crate::push::Push;
use crate::signing::Clock;
use crate::ws::Hub;

/// Why calls could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// The ICE provider could not be built.
    #[error("setting up the ICE provider: {0}")]
    Ice(#[from] IceSetupError),
    /// The call policy is invalid (the grace, most likely).
    #[error("the call policy: {0}")]
    Policy(#[from] PolicyError),
    /// The forwarding unit's media socket could not be bound.
    #[error("binding the forwarding unit's media socket at {addr}: {source}")]
    SfuSocket {
        /// Where.
        addr: SocketAddr,
        /// Why.
        source: std::io::Error,
    },
}

/// What [`host`] needs from the state being built.
pub struct Parts<'a> {
    /// The calls configuration.
    pub config: &'a CallsConfig,
    /// How long a dropped participant stays suspended (§9.3).
    pub grace: Duration,
    /// How long a direct call rings, when shorter than the advertised
    /// `ringSeconds` (`AppStateBuilder::call_ring`, a test seam).
    pub ring: Option<Duration>,
    /// Who may ring whom: the DM layer (§9.7 *Who may ring*).
    pub ring_gate: Weak<dyn RingGate>,
    /// The notification feed, for `missedCall` entries (§10.1).
    pub feed: &'a Arc<Notifications>,
    /// Web Push, when it is offered: the ring, ring-ended and missed-call
    /// pushes (§10.3).
    pub push: Option<&'a Arc<Push>>,
    /// The client Cloudflare's API is reached through, in place of one
    /// pinned to its real origin (a local stand-in, in tests).
    pub cloudflare_client: Option<ServiceClient>,
    /// Host channel calls in `sfu`, with the media socket bound here,
    /// whatever the switch says (`AppStateBuilder::sfu_topology`, a test
    /// seam; see [`host`]).
    pub sfu_bind: Option<SocketAddr>,
    /// The database, where the month's egress meter is kept.
    pub db: &'a Arc<Db>,
    /// Groups, channels and access.
    pub groups: &'a Arc<Groups>,
    /// The WebSocket hub.
    pub ws: &'a Arc<Hub>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// Where the call tasks run.
    pub runtime: &'a Handle,
}

/// Host calls if `parts.config` lets the provider advertise them
/// ([`CallsConfig::capabilities`]: the switch is on and an ICE provider is
/// named); `None` otherwise, so discovery and behaviour always agree.
///
/// The forwarding unit runs, and channel calls get `sfu` with the
/// configured caps, exactly when `sfu` is advertised
/// ([`CallsConfig::hosts_sfu`]: `CALLS_SFU_ENABLED` with the public
/// address): its socket binds `127.0.0.1:CALLS_SFU_GUEST_PORT`
/// ([`super::config::SfuConfig::bind_addr`]), where jkbase forwards the
/// public port. `parts.sfu_bind`, a test seam, runs it at another address,
/// switched on or not. Direct calls ring for
/// [`super::config::RING_SECONDS`], or `parts.ring` when a test sets it.
pub fn host(parts: Parts<'_>) -> Result<Option<Arc<CallHub>>, SetupError> {
    if parts.config.capabilities().is_none() {
        return Ok(None);
    }
    let ice = match parts.cloudflare_client {
        Some(client) => IceProvider::with_cloudflare_client(parts.config, || Ok(client))?,
        None => IceProvider::from_config(parts.config)?,
    };
    let Some(ice) = ice else {
        return Ok(None);
    };
    let bind = parts.sfu_bind.or_else(|| {
        parts
            .config
            .hosts_sfu()
            .then(|| parts.config.sfu.bind_addr())
    });
    let sfu = bind
        .map(|addr| listen(addr, parts.config, parts.clock.clone(), parts.runtime))
        .transpose()?;
    let sfu_caps = sfu.as_ref().map(|_| TopologyCaps {
        max_participants: parts.config.sfu.max_participants,
        max_video_tracks: parts.config.sfu.max_video_tracks,
    });
    let mut policy = Policy::new(
        Some(MESH_CAPS),
        sfu_caps,
        NonZeroU32::new(RING_SECONDS),
        parts.grace,
    )?;
    if let Some(after) = parts.ring {
        policy = policy.ring_after(after)?;
    }
    let book = Arc::new(CallBook::new(policy));
    let calls = CallHub::new(
        book.clone(),
        ice,
        parts.groups.clone(),
        parts.clock.clone(),
        parts.runtime.clone(),
        sfu,
        MeterStore::new(parts.db.clone()),
    );
    parts.groups.host_calls(book);
    calls.attach(parts.ws);
    calls.attach_notices(RingNotices::new(NoticeParts {
        gate: parts.ring_gate.clone(),
        feed: parts.feed.clone(),
        push: parts.push.cloned(),
        ws: Arc::downgrade(parts.ws),
        home: parts.groups.home().clone(),
        clock: parts.clock,
        runtime: parts.runtime.clone(),
    }));
    calls.attach_ring_gate(parts.ring_gate);
    parts.ws.host_calls(calls.clone());
    follow::start(
        parts.runtime,
        &calls,
        parts.groups,
        parts.ws.config().recheck_interval,
    );
    Ok(Some(calls))
}

/// Bind the media socket at `addr`. Its host candidate is the configured
/// public address (`CALLS_SFU_PUBLIC_IP`, `CALLS_SFU_PUBLIC_PORT`), or,
/// when none is configured, the address it bound (a socket clients reach
/// directly, as in tests over loopback). Its capacity starts unrestored:
/// no `sfu` receiver is admitted until the month's meter is read
/// ([`CallHub::restore_meter`]).
fn listen(
    addr: SocketAddr,
    config: &CallsConfig,
    clock: Arc<dyn Clock>,
    runtime: &Handle,
) -> Result<SfuListen, SetupError> {
    let fail = |source| SetupError::SfuSocket { addr, source };
    let socket = std::net::UdpSocket::bind(addr).map_err(fail)?;
    socket.set_nonblocking(true).map_err(fail)?;
    let bound = socket.local_addr().map_err(fail)?;
    let _entered = runtime.enter();
    let socket = tokio::net::UdpSocket::from_std(socket).map_err(fail)?;
    Ok(SfuListen {
        socket,
        public: config.sfu.public_addr.unwrap_or(bound),
        capacity: Arc::new(Capacity::new(&config.sfu, clock)),
    })
}
