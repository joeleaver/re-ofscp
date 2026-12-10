//! The ICE-server provider seam (spec §9.4 *ICE servers*, §9.9 *TURN*;
//! docs/decisions/0028 *ICE servers and TURN*).
//!
//! Every call session carries `iceServers`: STUN, plus TURN with
//! short-lived credentials minted for that session. No TURN server runs in
//! this binary; an [`IceProvider`] obtains them from Cloudflare Realtime
//! TURN or a coturn-compatible server. A failure is an [`IceError`], which
//! the join answers with `service_unavailable` (`503`) rather than handing
//! out a list without TURN.

pub mod cloudflare;
pub mod coturn;

use ofscp_core::wire::{IceServer, SessionId};

use self::cloudflare::{CLOUDFLARE_ORIGIN, Cloudflare};
use self::coturn::Coturn;
use super::config::{CallsConfig, IceConfig};
use crate::outbound::service::{ServiceClient, ServiceConfig};
use crate::outbound::{BuildError, OutboundError};

/// Where a call session's `iceServers` come from.
#[derive(Debug)]
pub enum IceProvider {
    /// Cloudflare Realtime TURN.
    Cloudflare(Cloudflare),
    /// A coturn-compatible server with a shared secret.
    Coturn(Coturn),
}

/// Why no `iceServers` could be produced. Answered as
/// `service_unavailable` (`503`). Never carries a token or a credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IceError {
    /// The provider could not be reached, timed out, redirected, or sent
    /// too much.
    #[error("ICE provider unreachable: {0}")]
    Unreachable(#[from] OutboundError),
    /// The provider answered with an error status.
    #[error("ICE provider answered {0}")]
    Status(u16),
    /// The provider's answer is not JSON of the expected shape.
    #[error("ICE provider answer does not parse (line {line}, column {column})")]
    MalformedAt {
        /// Where parsing failed.
        line: usize,
        /// Where parsing failed.
        column: usize,
    },
    /// The provider's answer parses but breaks a rule.
    #[error("ICE provider answer is malformed: {0}")]
    Malformed(&'static str),
    /// The provider's answer has no TURN server.
    #[error("ICE provider answer has no TURN server")]
    NoTurn,
}

/// Why an [`IceProvider`] could not be built from its configuration.
#[derive(Debug, thiserror::Error)]
pub enum IceSetupError {
    /// The HTTP client could not be built.
    #[error(transparent)]
    Client(#[from] BuildError),
    /// The API token cannot be sent in a header.
    #[error("the Cloudflare API token is not a valid header value")]
    Token,
}

impl IceProvider {
    /// The provider `config` names, or `None` when it names none. Cloudflare
    /// is reached at [`CLOUDFLARE_ORIGIN`] with the production
    /// [`ServiceConfig`].
    pub fn from_config(config: &CallsConfig) -> Result<Option<Self>, IceSetupError> {
        Self::with_cloudflare_client(config, || {
            ServiceClient::new(CLOUDFLARE_ORIGIN, &ServiceConfig::new())
        })
    }

    /// As [`Self::from_config`], with Cloudflare reached through the client
    /// `client` builds (a local stand-in, in tests).
    pub fn with_cloudflare_client(
        config: &CallsConfig,
        client: impl FnOnce() -> Result<ServiceClient, BuildError>,
    ) -> Result<Option<Self>, IceSetupError> {
        Ok(match &config.ice {
            None => None,
            Some(IceConfig::Cloudflare { key_id, api_token }) => Some(Self::Cloudflare(
                Cloudflare::new(client()?, key_id, &api_token.0, config.turn_ttl_secs)?,
            )),
            Some(IceConfig::Coturn { secret, urls }) => Some(Self::Coturn(Coturn::new(
                &secret.0,
                urls.clone(),
                config.turn_ttl_secs,
            ))),
        })
    }

    /// The `iceServers` for participant session `session`, at Unix time
    /// `now` (§9.4): STUN and TURN, with a TURN credential minted for this
    /// session that lives the configured ttl (§9.9).
    pub async fn ice_servers(
        &self,
        session: &SessionId,
        now: i64,
    ) -> Result<Vec<IceServer>, IceError> {
        match self {
            Self::Cloudflare(c) => c.ice_servers().await,
            Self::Coturn(c) => Ok(c.ice_servers(session, now)),
        }
    }

    /// End the TURN credentials in `servers` (as [`Self::ice_servers`]
    /// returned them for a participation that has ended), where the
    /// provider can (§9.9). A shared-secret credential cannot be revoked
    /// and simply expires, so for coturn this does nothing.
    pub async fn revoke(&self, servers: &[IceServer]) -> Result<(), IceError> {
        match self {
            Self::Cloudflare(c) => c.revoke(servers).await,
            Self::Coturn(_) => Ok(()),
        }
    }
}
