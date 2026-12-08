//! Runtime configuration, read from the environment.
//!
//! On jkbase the runtime clears the environment, so every variable here is
//! supplied as a project secret (`jkbase secret set KEY=value`).

use std::net::SocketAddr;
use std::sync::Arc;

use re_ofscp_types::Authority;
use re_ofscp_types::auth::RegistrationMode;

use crate::admin::origin::AdminOrigin;
use crate::mail::MailConfig;
use crate::media::config::MediaConfig;
use crate::origin::same_host;
use crate::provider_key::ProviderKey;
use crate::push::vapid::VapidKey;
use crate::replay::ReplayLimits;

/// Server configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// The public provider domain — the OFSCP authority every signature binds
    /// to (spec §4.4.2). MUST equal the host clients use. Required; a
    /// non-canonical spelling (`Social.Example`, `:443`) is normalised.
    pub domain: Authority,
    /// Address to listen on (`BIND`, default `0.0.0.0:8080`; jkbase routes to `port = 8080`).
    pub bind: SocketAddr,
    /// rhypedb binary-protocol address (`RHYPEDB_ADDR`, default `127.0.0.1:4201`,
    /// where jkbase's managed `[database]` listens inside the app VM).
    pub rhypedb_addr: String,
    /// A request header carrying the client's address, set by a trusted
    /// reverse proxy (`CLIENT_IP_HEADER`, e.g. `x-forwarded-for`; its
    /// **last** entry, the one the proxy appended, is used). Unset: the TCP
    /// peer address. Only set this when every request passes through that
    /// proxy, or clients can choose their own rate-limit key.
    pub client_ip_header: Option<String>,
    /// Who may register (`REGISTRATION`, §4.1.1): `invite` (the default),
    /// `open` (anyone; rate limits still apply) or `closed` (admins create
    /// every account). See docs/decisions/0004.
    pub registration: RegistrationMode,
    /// How long a guest account lasts (`GUEST_LIFETIME_DAYS`, 1 to 365,
    /// default 30): its `expiresAt` is this long after it is created, and
    /// it is revoked once that has passed (§4.8, docs/decisions/0031).
    pub guest_lifetime_secs: i64,
    /// Replay-store bounds (spec §4.5):
    /// * `REPLAY_LOCAL_TOTAL` / `REPLAY_REMOTE_TOTAL`: live nonces from local
    ///   and from remote signers (default 250 000 each; full → `503` for that
    ///   side only);
    /// * `REPLAY_PER_SIGNER`: per signer (default 6 000, about 10 signed
    ///   requests/s sustained; over → `429`);
    /// * `REPLAY_PER_REMOTE_DOMAIN`: per remote registrable domain (default
    ///   25 000; over → `429`);
    /// * `REPLAY_HANDSHAKES`: recorded WebSocket handshakes, beside both
    ///   (default 50 000); past it they are not recorded.
    pub replay: ReplayLimits,
    /// Seals admin TOTP secrets at rest (`ADMIN_SECRET_KEY`: 32 random
    /// bytes, base64). Unset: the admin API is off (docs/decisions/0005).
    pub admin_secret_key: Option<Redacted<[u8; 32]>>,
    /// One-time token for creating the first admin (`ADMIN_SETUP_TOKEN`, at
    /// least 32 characters). Useless once an admin exists; remove it then.
    pub admin_setup_token: Option<Redacted<String>>,
    /// Where the admin console is served from (`ADMIN_BASE_URL`, required
    /// with `ADMIN_SECRET_KEY`, else `https://{DOMAIN}`), and whether it also accepts plain http on a
    /// loopback host (`ADMIN_LOOPBACK_HTTP`; docs/decisions/0005, 0029).
    pub admin_origin: AdminOrigin,
    /// Peers the outbound-request address rule does not apply to
    /// (`OUTBOUND_ALLOW_HOSTS`: comma-separated authorities, e.g.
    /// `peer.internal,localhost:8443`; default none). Every other outbound
    /// rule (https only, no redirects, time and size bounds) still applies.
    /// For development and private peerings only: a listed host may be on
    /// loopback or an internal network (spec §8 "Outbound requests",
    /// docs/decisions/0006). Each entry is matched as a whole authority,
    /// port included.
    pub outbound_allow_hosts: Vec<Authority>,
    /// The provider signing key (`PROVIDER_SIGNING_KEY`: a 32-byte Ed25519
    /// seed, base64, e.g. `openssl rand -base64 32`). Required: every
    /// provider publishes one in discovery (§8.1, docs/decisions/0007).
    /// Changing it rotates the key and its id.
    pub provider_key: ProviderKey,
    /// How to reach the operator, published in discovery as
    /// `provider.contact` (`PROVIDER_CONTACT`, e.g. `mailto:ops@example.com`
    /// or an `https:` URL). Default: `mailto:admin@{host}`, the host of
    /// `DOMAIN` without its port.
    pub contact: String,
    /// Identifies this provider to push services (`VAPID_PRIVATE_KEY`: a
    /// 32-byte P-256 private key, base64, e.g. `openssl rand -base64 32`).
    /// Unset: Web Push is off (docs/decisions/0024). Keep it: browsers'
    /// subscriptions are bound to it, so changing it ends every one.
    pub vapid: Option<Arc<VapidKey>>,
    /// Media uploads and attachment serving (`MEDIA_*`,
    /// docs/decisions/0029).
    pub media: MediaConfig,
    /// Whether `GET /api/providers` shares the known-providers list
    /// (`SHARE_KNOWN_PROVIDERS`: `true` or `false`, default `false`; §8.6,
    /// docs/decisions/0034). Off, the endpoint answers `403`. Sharing
    /// exposes part of the federation graph, so it is opt-in, and it is
    /// advertised in discovery as `capabilities.discovery.sharesKnownProviders`.
    pub share_known_providers: bool,
    /// The outbound mail transport (`MAIL_TRANSPORT`, `MAIL_FROM` and the
    /// `SMTP_*` variables: `mail::config`). Unset: no mail, so account
    /// recovery by email is not offered (docs/decisions/0033).
    pub mail: Option<MailConfig>,
    /// Workers sending recovery mail (`RECOVERY_MAIL_WORKERS`, 1 to
    /// `recovery::delivery::MAX_WORKERS`, default
    /// `recovery::delivery::DEFAULT_WORKERS`; docs/decisions/0033). Each
    /// may hold one SMTP connection; more of them keep one slow send from
    /// holding up the rest.
    pub recovery_mail_workers: usize,
}

/// A secret configuration value: `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted<T>(pub T);

impl<T> std::fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Shortest accepted `ADMIN_SETUP_TOKEN`.
pub const MIN_SETUP_TOKEN_LEN: usize = 32;

/// `GUEST_LIFETIME_DAYS` when unset.
pub const DEFAULT_GUEST_LIFETIME_DAYS: i64 = 30;
/// Longest accepted `GUEST_LIFETIME_DAYS`.
pub const MAX_GUEST_LIFETIME_DAYS: i64 = 365;
const SECS_PER_DAY: i64 = 24 * 60 * 60;

/// A configuration error.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required environment variable {0}")]
    Missing(&'static str),
    #[error("invalid value for {name}: {reason}")]
    Invalid { name: &'static str, reason: String },
}

impl Config {
    /// Read the configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Read the configuration through `get` (testable without touching the real env).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let domain = get("DOMAIN")
            .filter(|d| !d.trim().is_empty())
            .ok_or(ConfigError::Missing("DOMAIN"))?;
        let domain = Authority::canonicalize(domain.trim()).map_err(|e| ConfigError::Invalid {
            name: "DOMAIN",
            reason: e.to_string(),
        })?;
        let bind = get("BIND")
            .unwrap_or_else(|| "0.0.0.0:8080".to_owned())
            .parse()
            .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
                name: "BIND",
                reason: e.to_string(),
            })?;
        let rhypedb_addr = get("RHYPEDB_ADDR").unwrap_or_else(|| "127.0.0.1:4201".to_owned());
        let replay = ReplayLimits {
            local_total: positive(&get, "REPLAY_LOCAL_TOTAL", 250_000)?,
            remote_total: positive(&get, "REPLAY_REMOTE_TOTAL", 250_000)?,
            per_signer: positive(&get, "REPLAY_PER_SIGNER", 6_000)?,
            per_remote_domain: positive(&get, "REPLAY_PER_REMOTE_DOMAIN", 25_000)?,
            handshakes: positive(&get, "REPLAY_HANDSHAKES", 50_000)?,
        };
        let client_ip_header = get("CLIENT_IP_HEADER")
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty());
        if let Some(h) = &client_ip_header
            && axum::http::HeaderName::from_bytes(h.as_bytes()).is_err()
        {
            return Err(ConfigError::Invalid {
                name: "CLIENT_IP_HEADER",
                reason: "not a valid header name".to_owned(),
            });
        }
        let registration = match get("REGISTRATION").as_deref().map(str::trim) {
            None | Some("invite") => RegistrationMode::Invite,
            Some("open") => RegistrationMode::Open,
            Some("closed") => RegistrationMode::Closed,
            Some(other) => {
                return Err(ConfigError::Invalid {
                    name: "REGISTRATION",
                    reason: format!(
                        "{other:?} is not supported: use \"invite\", \"open\" or \"closed\""
                    ),
                });
            }
        };
        let guest_lifetime_secs = match get("GUEST_LIFETIME_DAYS").as_deref().map(str::trim) {
            None => DEFAULT_GUEST_LIFETIME_DAYS,
            Some(v) => v
                .parse::<i64>()
                .ok()
                .filter(|d| (1..=MAX_GUEST_LIFETIME_DAYS).contains(d))
                .ok_or(ConfigError::Invalid {
                    name: "GUEST_LIFETIME_DAYS",
                    reason: format!(
                        "must be a whole number of days, 1 to {MAX_GUEST_LIFETIME_DAYS}"
                    ),
                })?,
        } * SECS_PER_DAY;
        let admin_secret_key = match get("ADMIN_SECRET_KEY").map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) => Some(Redacted(decode_key(&v).ok_or(ConfigError::Invalid {
                name: "ADMIN_SECRET_KEY",
                reason: "must be 32 bytes, base64 (e.g. `openssl rand -base64 32`)".to_owned(),
            })?)),
        };
        let admin_setup_token = match get("ADMIN_SETUP_TOKEN").map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) if v.len() >= MIN_SETUP_TOKEN_LEN => Some(Redacted(v)),
            Some(_) => {
                return Err(ConfigError::Invalid {
                    name: "ADMIN_SETUP_TOKEN",
                    reason: format!("must be at least {MIN_SETUP_TOKEN_LEN} characters"),
                });
            }
        };
        let admin_origin = AdminOrigin::from_lookup(&get, &domain, admin_secret_key.is_some())?;
        let share_known_providers = match get("SHARE_KNOWN_PROVIDERS").as_deref().map(str::trim) {
            None | Some("false") => false,
            Some("true") => true,
            Some(other) => {
                return Err(ConfigError::Invalid {
                    name: "SHARE_KNOWN_PROVIDERS",
                    reason: format!("{other:?} is not \"true\" or \"false\""),
                });
            }
        };
        let outbound_allow_hosts = match get("OUTBOUND_ALLOW_HOSTS") {
            None => Vec::new(),
            Some(v) => v
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(|h| {
                    Authority::canonicalize(h).map_err(|e| ConfigError::Invalid {
                        name: "OUTBOUND_ALLOW_HOSTS",
                        reason: format!("{h:?}: {e}"),
                    })
                })
                .collect::<Result<_, _>>()?,
        };
        let provider_key = match get("PROVIDER_SIGNING_KEY").map(|v| v.trim().to_owned()) {
            None => return Err(ConfigError::Missing("PROVIDER_SIGNING_KEY")),
            Some(v) => ProviderKey::from_seed(
                &decode_key(&v).ok_or(ConfigError::Invalid {
                    name: "PROVIDER_SIGNING_KEY",
                    reason:
                        "must be a 32-byte Ed25519 seed, base64 (e.g. `openssl rand -base64 32`)"
                            .to_owned(),
                })?,
            ),
        };
        let contact = match get("PROVIDER_CONTACT").map(|v| v.trim().to_owned()) {
            None => format!("mailto:admin@{}", host_of(&domain)),
            Some(v) if is_contact_uri(&v) => v,
            Some(_) => {
                return Err(ConfigError::Invalid {
                    name: "PROVIDER_CONTACT",
                    reason: "must be a mailto: or https: URI, e.g. mailto:ops@example.com"
                        .to_owned(),
                });
            }
        };
        let vapid = match get("VAPID_PRIVATE_KEY").map(|v| v.trim().to_owned()) {
            None => None,
            Some(v) => Some(Arc::new(
                decode_key(&v)
                    .and_then(|k| VapidKey::from_bytes(&k))
                    .ok_or(ConfigError::Invalid {
                        name: "VAPID_PRIVATE_KEY",
                        reason: "must be a 32-byte P-256 private key, base64 (e.g. `openssl rand \
                                 -base64 32`)"
                            .to_owned(),
                    })?,
            )),
        };
        let mail = MailConfig::from_lookup(&get)?;
        let recovery_mail_workers = positive(
            &get,
            "RECOVERY_MAIL_WORKERS",
            crate::recovery::delivery::DEFAULT_WORKERS,
        )?;
        if recovery_mail_workers > crate::recovery::delivery::MAX_WORKERS {
            return Err(ConfigError::Invalid {
                name: "RECOVERY_MAIL_WORKERS",
                reason: format!("must be at most {}", crate::recovery::delivery::MAX_WORKERS),
            });
        }
        let media = MediaConfig::from_lookup(&get, &domain)?;
        if let (Some(admin), Some(files)) = (&admin_origin.separate_host, &media.separate_host)
            && same_host(admin, files)
        {
            // §5.8: attachments come from an origin that serves no web
            // client; the console is one (and cookies ignore ports).
            return Err(ConfigError::Invalid {
                name: "MEDIA_BASE_URL",
                reason: "must not name the admin console's host (ADMIN_BASE_URL)".to_owned(),
            });
        }
        Ok(Self {
            mail,
            recovery_mail_workers,
            domain,
            vapid,
            media,
            provider_key,
            contact,
            outbound_allow_hosts,
            admin_secret_key,
            admin_setup_token,
            admin_origin,
            bind,
            rhypedb_addr,
            client_ip_header,
            registration,
            guest_lifetime_secs,
            replay,
            share_known_providers,
        })
    }
}

/// A `mailto:` or `https:` URI (scheme in any case, RFC 3986 §3.1) with
/// something after the scheme and no whitespace or control characters.
fn is_contact_uri(v: &str) -> bool {
    let rest = ["mailto:", "https://"].iter().find_map(|scheme| {
        v.get(..scheme.len())
            .filter(|p| p.eq_ignore_ascii_case(scheme))
            .map(|_| &v[scheme.len()..])
    });
    rest.is_some_and(|r| !r.is_empty()) && !v.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `domain` without its `:port` (an IPv6 literal keeps its brackets).
fn host_of(domain: &Authority) -> &str {
    let s = domain.as_str();
    if s.starts_with('[') {
        return s.find(']').map_or(s, |end| &s[..=end]);
    }
    s.rsplit_once(':').map_or(s, |(host, _)| host)
}

/// A 32-byte key in standard or URL-safe base64, padded or not.
fn decode_key(v: &str) -> Option<[u8; 32]> {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(v).ok())
        .and_then(|b| b.try_into().ok())
}

/// A positive integer variable, or `default` when unset.
pub(crate) fn positive(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: usize,
) -> Result<usize, ConfigError> {
    match get(name) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or(ConfigError::Invalid {
                name,
                reason: "must be a positive integer".to_owned(),
            }),
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
