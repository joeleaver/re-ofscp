//! Turning calls on for a provider (§9.1; 0028, *Delivery*).
//!
//! A provider hosts calls once the operator switches them on
//! (`CALLS_ENABLED`) and an ICE provider is configured: then
//! [`host`] builds the call machine and its async shell, and plugs them
//! into the groups layer (call channels, `callLimit`, the live `call`
//! summary), the WebSocket hub (the `call.*` commands, disconnects) and
//! the access follower. Otherwise nothing is built and every call
//! surface keeps answering as a provider without `capabilities.calls`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ofscp_core::wire::TopologyCaps;
use tokio::runtime::Handle;

use super::config::{CallsConfig, MESH_CAPS};
use super::hub::CallHub;
use super::ice::{IceProvider, IceSetupError};
use super::live::CallBook;
use super::sfu::SfuListen;
use super::{Policy, PolicyError, follow};
use crate::groups::Groups;
use crate::outbound::service::ServiceClient;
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
    /// The client Cloudflare's API is reached through, in place of one
    /// pinned to its real origin (a local stand-in, in tests).
    pub cloudflare_client: Option<ServiceClient>,
    /// Host channel calls in `sfu`, with the media socket bound here
    /// (`AppStateBuilder::sfu_topology`; see [`host`]).
    pub sfu_bind: Option<SocketAddr>,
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
/// Discovery advertises only `mesh`, and production offers only `mesh`,
/// even when the SFU is configured: simulcast, the egress budget and the
/// monthly ceiling are not built yet, and every merge must conform (0028,
/// *Delivery*, stage 4). The forwarding unit runs only behind the internal
/// switch `parts.sfu_bind` (`AppStateBuilder::sfu_topology`, which nothing
/// in production sets): then channel calls get `sfu` with the configured
/// caps. No ringing either: `directCalls` is not advertised, so a direct
/// call never rings.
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
    let sfu = parts
        .sfu_bind
        .map(|addr| listen(addr, parts.config, parts.runtime))
        .transpose()?;
    let sfu_caps = sfu.as_ref().map(|_| TopologyCaps {
        max_participants: parts.config.sfu.max_participants,
        max_video_tracks: parts.config.sfu.max_video_tracks,
    });
    let policy = Policy::new(Some(MESH_CAPS), sfu_caps, None, parts.grace)?;
    let book = Arc::new(CallBook::new(policy));
    let calls = CallHub::new(
        book.clone(),
        ice,
        parts.groups.clone(),
        parts.clock,
        parts.runtime.clone(),
        sfu,
    );
    parts.groups.host_calls(book);
    calls.attach(parts.ws);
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
/// directly, as in tests over loopback).
fn listen(
    addr: SocketAddr,
    config: &CallsConfig,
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
    })
}
