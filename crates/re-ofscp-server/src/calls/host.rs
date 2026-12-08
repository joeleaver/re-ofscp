//! Turning calls on for a provider (§9.1; 0028, *Delivery*).
//!
//! A provider hosts calls once the operator switches them on
//! (`CALLS_ENABLED`) and an ICE provider is configured: then
//! [`host`] builds the call machine and its async shell, and plugs them
//! into the groups layer (call channels, `callLimit`, the live `call`
//! summary), the WebSocket hub (the `call.*` commands, disconnects) and
//! the access follower. Otherwise nothing is built and every call
//! surface keeps answering as a provider without `capabilities.calls`.

use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;

use super::config::{CallsConfig, MESH_CAPS};
use super::hub::CallHub;
use super::ice::{IceProvider, IceSetupError};
use super::live::CallBook;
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
/// Only `mesh` is offered, even when the SFU is configured: the forwarding
/// unit is not built yet, and advertising a topology no join can use would
/// break §9.1 (0028, *Delivery*: mesh ships first). No ringing either:
/// `directCalls` is not advertised, so a direct call never rings.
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
    let policy = Policy::new(Some(MESH_CAPS), None, None, parts.grace)?;
    let book = Arc::new(CallBook::new(policy));
    let calls = CallHub::new(
        book.clone(),
        ice,
        parts.groups.clone(),
        parts.clock,
        parts.runtime.clone(),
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
