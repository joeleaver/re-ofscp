//! Calls configuration (docs/decisions/0028 *ICE servers and TURN*,
//! *Infrastructure*, *Egress*). Every variable is a jkbase secret, since
//! the runtime clears the environment.
//!
//! * **ICE provider** (§9.4 `iceServers`): Cloudflare Realtime TURN when
//!   `CALLS_TURN_CLOUDFLARE_KEY_ID` and `CALLS_TURN_CLOUDFLARE_API_TOKEN`
//!   are set; otherwise a coturn-compatible server when
//!   `CALLS_TURN_COTURN_SECRET` and `CALLS_TURN_COTURN_URLS` are; otherwise
//!   none. Half of a pair is an error. `CALLS_TURN_TTL` bounds every
//!   credential's life (§9.9).
//! * **SFU**: `CALLS_SFU_PUBLIC_IP` and `CALLS_SFU_PUBLIC_PORT` (both or
//!   neither), the loopback port it binds (`CALLS_SFU_GUEST_PORT`), its
//!   caps, its egress rate and its monthly egress ceiling.
//! * **The switches**: `CALLS_ENABLED` (`true` or `false`, default
//!   `false`). Calls are hosted only when the operator turns them on *and*
//!   an ICE provider is configured (0028, *Capability gate*), so having
//!   the TURN secrets set does not by itself make a deploy advertise
//!   calls. A provider that hosts calls hosts direct calls too
//!   (`directCalls`, ringing [`RING_SECONDS`]). `CALLS_SFU_ENABLED` (default `false`) turns the
//!   forwarding unit on: with calls hosted, it binds
//!   `127.0.0.1:CALLS_SFU_GUEST_PORT`, hosts channel calls in `sfu` and
//!   advertises it. It needs the public address, so switching it on
//!   without `CALLS_SFU_PUBLIC_IP` and `CALLS_SFU_PUBLIC_PORT` fails at
//!   startup (0028, *Delivery*, stage 4b).
//!
//! What this configuration lets the provider advertise in
//! `capabilities.calls` (§9.1) is [`CallsConfig::capabilities`].

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ofscp_core::wire::{CallsCapabilities, SfuCaps, TopologyCaps};

use super::ice::coturn::TurnUrl;
use crate::config::{ConfigError, Redacted};

/// How long a direct call rings before it is missed (§9.1 `ringSeconds`,
/// the spec's recommendation).
pub const RING_SECONDS: u32 = 45;

/// Default `CALLS_TURN_TTL`: 4 hours.
pub const DEFAULT_TURN_TTL_SECS: u32 = 4 * 60 * 60;
/// Accepted `CALLS_TURN_TTL` range: 10 minutes to 24 hours. A credential
/// must outlive a call (an allocation re-authenticates on every refresh),
/// and should not outlive it by much (§9.9).
pub const TURN_TTL_SECS: std::ops::RangeInclusive<u32> = 600..=86_400;
/// Default `CALLS_SFU_GUEST_PORT`: the loopback port jkbase's `[l4.sfu]`
/// forwards to (0028, *Infrastructure*).
pub const DEFAULT_SFU_GUEST_PORT: u16 = 24_000;
/// Default `CALLS_SFU_MAX_PARTICIPANTS`.
pub const DEFAULT_SFU_MAX_PARTICIPANTS: u32 = 25;
/// Default `CALLS_SFU_MAX_VIDEO_TRACKS`.
pub const DEFAULT_SFU_MAX_VIDEO_TRACKS: u32 = 16;
/// Default `CALLS_SFU_EGRESS_BPS`: 24 MiB per second, in bytes per second.
pub const DEFAULT_SFU_EGRESS_BYTES_PER_SEC: u64 = 24 * 1024 * 1024;
/// Default `CALLS_SFU_MONTHLY_BYTES`: 60 GiB, in bytes. It keeps SFU
/// egress well inside the project's 100 GiB monthly quota.
pub const DEFAULT_SFU_MONTHLY_BYTES: u64 = 60 * 1024 * 1024 * 1024;
/// Largest accepted SFU participant and video-track cap.
pub const MAX_SFU_CAP: u32 = 1_000;
/// Shortest accepted `CALLS_TURN_COTURN_SECRET`: anyone holding it can
/// mint TURN credentials, so it must not be guessable.
pub const MIN_COTURN_SECRET_LEN: usize = 16;
/// The caps `mesh` is advertised with: the §9.1 ceiling, since every
/// participant uploads every track once per peer.
pub const MESH_CAPS: TopologyCaps = TopologyCaps {
    max_participants: 8,
    max_video_tracks: 4,
};

/// The calls configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallsConfig {
    /// The operator's switch (`CALLS_ENABLED`, default `false`): without
    /// it no calls are hosted, whatever else is configured.
    pub enabled: bool,
    /// Where `iceServers` come from; `None` when no provider is configured.
    pub ice: Option<IceConfig>,
    /// How long a minted TURN credential lives, in seconds
    /// (`CALLS_TURN_TTL`, default [`DEFAULT_TURN_TTL_SECS`], within
    /// [`TURN_TTL_SECS`]).
    pub turn_ttl_secs: u32,
    /// The forwarding unit.
    pub sfu: SfuConfig,
}

/// An ICE provider and its secrets. `Debug` never prints a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IceConfig {
    /// Cloudflare Realtime TURN.
    Cloudflare {
        /// The TURN key's id (`CALLS_TURN_CLOUDFLARE_KEY_ID`).
        key_id: String,
        /// The TURN key's API token (`CALLS_TURN_CLOUDFLARE_API_TOKEN`).
        api_token: Redacted<String>,
    },
    /// A coturn-compatible server with a TURN REST shared secret.
    Coturn {
        /// The shared secret (`CALLS_TURN_COTURN_SECRET`, at least
        /// [`MIN_COTURN_SECRET_LEN`] characters).
        secret: Redacted<String>,
        /// The server's `turn:`/`turns:` URLs (`CALLS_TURN_COTURN_URLS`,
        /// comma-separated), handed to clients as given.
        urls: Vec<TurnUrl>,
    },
}

/// The forwarding unit's address, caps and budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfuConfig {
    /// The operator's switch (`CALLS_SFU_ENABLED`, default `false`):
    /// without it the forwarding unit is neither run nor advertised. Set,
    /// it needs [`SfuConfig::public_addr`].
    pub enabled: bool,
    /// The public address clients reach it at (`CALLS_SFU_PUBLIC_IP` and
    /// `CALLS_SFU_PUBLIC_PORT`); nothing inside the VM can learn it.
    /// `None`: no SFU.
    pub public_addr: Option<SocketAddr>,
    /// The loopback port its media socket binds (`CALLS_SFU_GUEST_PORT`,
    /// default 24000): where the platform forwards the public port.
    pub guest_port: u16,
    /// The most participants in an `sfu` call
    /// (`CALLS_SFU_MAX_PARTICIPANTS`, 2 to [`MAX_SFU_CAP`]).
    pub max_participants: u32,
    /// The most video tracks sent at once in an `sfu` call
    /// (`CALLS_SFU_MAX_VIDEO_TRACKS`, 1 to [`MAX_SFU_CAP`]).
    pub max_video_tracks: u32,
    /// The provider-wide egress budget, in **bytes** per second
    /// (`CALLS_SFU_EGRESS_BPS`, default 24 MiB/s).
    pub egress_bytes_per_sec: u64,
    /// The SFU's monthly egress ceiling, in bytes
    /// (`CALLS_SFU_MONTHLY_BYTES`, default [`DEFAULT_SFU_MONTHLY_BYTES`],
    /// positive). Once a month's SFU egress reaches it, new `sfu` joins
    /// are refused, so calls can never use up the project's quota and
    /// hibernate the provider.
    pub monthly_bytes: u64,
}

impl SfuConfig {
    /// Where the media socket binds in production: loopback, at the guest
    /// port jkbase's `[l4.sfu]` forwards the public port to (0028,
    /// *Infrastructure*).
    pub fn bind_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.guest_port)
    }

    /// What `capabilities.calls.sfu` says when `sfu` is advertised (§9.1):
    /// the caps, and `simulcast: true`, since the forwarding unit accepts
    /// simulcast and chooses which layer to forward to whom (§9.4; 0028,
    /// **Simulcast**). `simulcast` lives only inside `sfu`, so it is
    /// advertised exactly when `sfu` is.
    pub fn caps(&self) -> SfuCaps {
        SfuCaps {
            max_participants: self.max_participants,
            max_video_tracks: self.max_video_tracks,
            simulcast: Some(true),
        }
    }
}

impl CallsConfig {
    /// Read the calls configuration through `get`.
    pub fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let sfu_enabled = switch(get, "CALLS_SFU_ENABLED")?;
        let public_addr = sfu_addr(get)?;
        // The unit tells clients only its public address: switched on
        // without one, it could be advertised and reached by nobody.
        if sfu_enabled && public_addr.is_none() {
            return Err(ConfigError::Missing("CALLS_SFU_PUBLIC_IP"));
        }
        Ok(Self {
            enabled: switch(get, "CALLS_ENABLED")?,
            ice: ice_config(get)?,
            turn_ttl_secs: bounded(get, "CALLS_TURN_TTL", DEFAULT_TURN_TTL_SECS, TURN_TTL_SECS)?,
            sfu: SfuConfig {
                enabled: sfu_enabled,
                public_addr,
                guest_port: port(get, "CALLS_SFU_GUEST_PORT")?.unwrap_or(DEFAULT_SFU_GUEST_PORT),
                max_participants: bounded(
                    get,
                    "CALLS_SFU_MAX_PARTICIPANTS",
                    DEFAULT_SFU_MAX_PARTICIPANTS,
                    2..=MAX_SFU_CAP,
                )?,
                max_video_tracks: bounded(
                    get,
                    "CALLS_SFU_MAX_VIDEO_TRACKS",
                    DEFAULT_SFU_MAX_VIDEO_TRACKS,
                    1..=MAX_SFU_CAP,
                )?,
                egress_bytes_per_sec: positive(get, "CALLS_SFU_EGRESS_BPS")?
                    .unwrap_or(DEFAULT_SFU_EGRESS_BYTES_PER_SEC),
                monthly_bytes: positive(get, "CALLS_SFU_MONTHLY_BYTES")?
                    .unwrap_or(DEFAULT_SFU_MONTHLY_BYTES),
            },
        })
    }

    /// What `capabilities.calls` may advertise (§9.1) under this
    /// configuration: nothing unless the operator switched calls on
    /// (`CALLS_ENABLED`); then `mesh` once an ICE provider is configured,
    /// and `sfu` too, with [`SfuConfig::caps`], when the forwarding unit is
    /// switched on (`CALLS_SFU_ENABLED`, which needs its public address).
    /// `None` means the provider hosts no calls. This one value gates
    /// discovery, hosting and the forwarding unit (`calls::host`), so they
    /// always agree: `sfu` is advertised exactly when channel calls are
    /// hosted in it (§9.1 forbids advertising a topology no join can use).
    /// Direct calls come with every call host: `directCalls` is `true`
    /// and `ringSeconds` is [`RING_SECONDS`] (§9.7).
    pub fn capabilities(&self) -> Option<CallsCapabilities> {
        if !self.enabled {
            return None;
        }
        self.ice.as_ref()?;
        let sfu = (self.sfu.enabled && self.sfu.public_addr.is_some()).then(|| self.sfu.caps());
        Some(CallsCapabilities {
            mesh: Some(MESH_CAPS),
            sfu,
            direct_calls: Some(true),
            ring_seconds: Some(RING_SECONDS),
        })
    }

    /// Whether the forwarding unit runs: calls are hosted, and `sfu` is
    /// advertised ([`CallsConfig::capabilities`]).
    pub fn hosts_sfu(&self) -> bool {
        self.capabilities().is_some_and(|c| c.sfu.is_some())
    }
}

/// A set variable's trimmed value; set but blank is an error.
fn value(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<String>, ConfigError> {
    match get(name) {
        None => Ok(None),
        Some(v) if v.trim().is_empty() => Err(invalid(name, "must not be empty")),
        Some(v) => Ok(Some(v.trim().to_owned())),
    }
}

fn invalid(name: &'static str, reason: &str) -> ConfigError {
    ConfigError::Invalid {
        name,
        reason: reason.to_owned(),
    }
}

/// Both variables of a pair, or neither; one alone is an error naming the
/// other as missing.
fn pair(
    get: &impl Fn(&str) -> Option<String>,
    a: &'static str,
    b: &'static str,
) -> Result<Option<(String, String)>, ConfigError> {
    match (value(get, a)?, value(get, b)?) {
        (Some(x), Some(y)) => Ok(Some((x, y))),
        (None, None) => Ok(None),
        (Some(_), None) => Err(ConfigError::Missing(b)),
        (None, Some(_)) => Err(ConfigError::Missing(a)),
    }
}

/// The ICE provider: Cloudflare first, then coturn. Both pairs are
/// validated even when Cloudflare wins, so a broken coturn setting is
/// never silently ignored.
fn ice_config(get: &impl Fn(&str) -> Option<String>) -> Result<Option<IceConfig>, ConfigError> {
    let cloudflare = pair(
        get,
        "CALLS_TURN_CLOUDFLARE_KEY_ID",
        "CALLS_TURN_CLOUDFLARE_API_TOKEN",
    )?;
    let coturn = pair(get, "CALLS_TURN_COTURN_SECRET", "CALLS_TURN_COTURN_URLS")?;
    let coturn = match coturn {
        None => None,
        Some((secret, urls)) => Some(coturn_config(secret, &urls)?),
    };
    match cloudflare {
        Some((key_id, api_token)) => {
            // The key id goes into a URL path, the token into a header.
            if !key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(invalid(
                    "CALLS_TURN_CLOUDFLARE_KEY_ID",
                    "must be letters, digits, '-' and '_' only",
                ));
            }
            if !api_token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(invalid(
                    "CALLS_TURN_CLOUDFLARE_API_TOKEN",
                    "must be printable ASCII without spaces",
                ));
            }
            Ok(Some(IceConfig::Cloudflare {
                key_id,
                api_token: Redacted(api_token),
            }))
        }
        None => Ok(coturn),
    }
}

fn coturn_config(secret: String, urls: &str) -> Result<IceConfig, ConfigError> {
    if secret.chars().count() < MIN_COTURN_SECRET_LEN {
        return Err(invalid(
            "CALLS_TURN_COTURN_SECRET",
            &format!("must be at least {MIN_COTURN_SECRET_LEN} characters"),
        ));
    }
    let urls = urls
        .split(',')
        .map(|u| {
            TurnUrl::parse(u.trim()).map_err(|e| invalid("CALLS_TURN_COTURN_URLS", &e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(IceConfig::Coturn {
        secret: Redacted(secret),
        urls,
    })
}

fn sfu_addr(get: &impl Fn(&str) -> Option<String>) -> Result<Option<SocketAddr>, ConfigError> {
    let Some((ip, port)) = pair(get, "CALLS_SFU_PUBLIC_IP", "CALLS_SFU_PUBLIC_PORT")? else {
        return Ok(None);
    };
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| invalid("CALLS_SFU_PUBLIC_IP", "must be an IPv4 or IPv6 address"))?;
    let port = parse_port(&port, "CALLS_SFU_PUBLIC_PORT")?;
    Ok(Some(SocketAddr::new(ip, port)))
}

/// The port `name` holds, if it is set.
fn port(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<u16>, ConfigError> {
    value(get, name)?.map(|v| parse_port(&v, name)).transpose()
}

/// `v` as a port from 1 to 65535.
fn parse_port(v: &str, name: &'static str) -> Result<u16, ConfigError> {
    v.parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| invalid(name, "must be a port from 1 to 65535"))
}

/// A `true`/`false` switch, `false` when unset; anything else is an error.
fn switch(get: &impl Fn(&str) -> Option<String>, name: &'static str) -> Result<bool, ConfigError> {
    match value(get, name)?.as_deref() {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(invalid(name, "must be `true` or `false`")),
    }
}

/// A whole number in `range`, or `default` when unset.
fn bounded(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u32,
    range: std::ops::RangeInclusive<u32>,
) -> Result<u32, ConfigError> {
    let Some(v) = value(get, name)? else {
        return Ok(default);
    };
    v.parse::<u32>()
        .ok()
        .filter(|n| range.contains(n))
        .ok_or_else(|| {
            invalid(
                name,
                &format!(
                    "must be a whole number from {} to {}",
                    range.start(),
                    range.end()
                ),
            )
        })
}

/// A positive whole number, if set.
fn positive(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
) -> Result<Option<u64>, ConfigError> {
    value(get, name)?
        .map(|v| {
            v.parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid(name, "must be a positive whole number"))
        })
        .transpose()
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
