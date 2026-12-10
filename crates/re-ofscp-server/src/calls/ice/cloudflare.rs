//! Cloudflare Realtime TURN (docs/decisions/0028 *ICE servers and TURN*):
//! the production ICE provider.
//!
//! * **Mint:** `POST /v1/turn/keys/{key id}/credentials/generate-ice-servers`
//!   with `Authorization: Bearer {token}` and `{"ttl": seconds}`. Cloudflare
//!   answers `201` with `{"iceServers": [...]}`: STUN, and TURN over UDP,
//!   TCP and TLS on 443 with a user name and credential (§9.4's TCP/TLS
//!   SHOULD).
//! * **Revoke:** `POST /v1/turn/keys/{key id}/credentials/{username}/revoke`
//!   with the same bearer, answered `204`; so a credential can end with the
//!   participation (§9.9).
//!
//! Requests go through a [`ServiceClient`] pinned to Cloudflare's origin.
//! Neither the token nor a minted credential is ever logged or put in an
//! error: an answer that does not parse is reported by its position only,
//! since a parser's message can quote the input.

use axum::http::{HeaderMap, HeaderValue, header};
use ofscp_core::wire::{IceServer, IceUrls};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;

use super::{IceError, IceSetupError};
use crate::config::Redacted;
use crate::outbound::service::ServiceClient;

/// Cloudflare's Realtime API origin.
pub const CLOUDFLARE_ORIGIN: &str = "https://rtc.live.cloudflare.com";

/// Mints and revokes Cloudflare TURN credentials.
#[derive(Debug)]
pub struct Cloudflare {
    client: ServiceClient,
    key_id: String,
    /// `Bearer {token}`, marked sensitive so the HTTP stack never prints it.
    authorization: Redacted<HeaderValue>,
    ttl_secs: u32,
}

impl Cloudflare {
    /// A minter using TURN key `key_id` and its API token through `client`
    /// (pinned to [`CLOUDFLARE_ORIGIN`] in production, to a stand-in in
    /// tests), each credential living `ttl_secs` seconds.
    pub fn new(
        client: ServiceClient,
        key_id: &str,
        api_token: &str,
        ttl_secs: u32,
    ) -> Result<Self, IceSetupError> {
        let mut authorization = HeaderValue::from_str(&format!("Bearer {api_token}"))
            .map_err(|_| IceSetupError::Token)?;
        authorization.set_sensitive(true);
        Ok(Self {
            client,
            key_id: key_id.to_owned(),
            authorization: Redacted(authorization),
            ttl_secs,
        })
    }

    /// Mint a credential and return Cloudflare's `iceServers`, checked.
    pub async fn ice_servers(&self) -> Result<Vec<IceServer>, IceError> {
        let path = format!(
            "/v1/turn/keys/{}/credentials/generate-ice-servers",
            self.key()
        );
        let body = serde_json::json!({ "ttl": self.ttl_secs }).to_string();
        let res = self
            .client
            .post(&path, self.headers(), Some(body.into_bytes()))
            .await?;
        if !res.status.is_success() {
            return Err(IceError::Status(res.status.as_u16()));
        }
        parse_ice_servers(&res.body)
    }

    /// Revoke every TURN credential in `servers` (as [`Self::ice_servers`]
    /// returned them), so none outlives the participation (§9.9). Stops at
    /// the first failure.
    pub async fn revoke(&self, servers: &[IceServer]) -> Result<(), IceError> {
        let mut done: Vec<&str> = Vec::new();
        for username in servers.iter().filter_map(|s| s.username.as_deref()) {
            if done.contains(&username) {
                continue;
            }
            let path = format!(
                "/v1/turn/keys/{}/credentials/{}/revoke",
                self.key(),
                utf8_percent_encode(username, NON_ALPHANUMERIC)
            );
            let res = self.client.post(&path, self.headers(), None).await?;
            if !res.status.is_success() {
                return Err(IceError::Status(res.status.as_u16()));
            }
            done.push(username);
        }
        Ok(())
    }

    fn key(&self) -> impl std::fmt::Display + '_ {
        utf8_percent_encode(&self.key_id, NON_ALPHANUMERIC)
    }

    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, self.authorization.0.clone());
        headers
    }
}

/// Cloudflare's answer. `iceServers` is a list from `generate-ice-servers`;
/// the older `generate` endpoint gave one object, which is accepted too.
#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "iceServers")]
    ice_servers: OneOrMany,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    Many(Vec<IceServer>),
    One(IceServer),
}

/// Parse and check an answer: every URL is a non-empty `stun:`, `stuns:`,
/// `turn:` or `turns:` URL, a TURN entry carries a user name and a
/// credential, and there is at least one TURN entry: a list without TURN
/// would strand clients behind symmetric NATs, so it is refused rather
/// than handed out (docs/decisions/0028).
pub(crate) fn parse_ice_servers(body: &[u8]) -> Result<Vec<IceServer>, IceError> {
    let answer: Answer = serde_json::from_slice(body).map_err(|e| IceError::MalformedAt {
        line: e.line(),
        column: e.column(),
    })?;
    let servers = match answer.ice_servers {
        OneOrMany::Many(v) => v,
        OneOrMany::One(s) => vec![s],
    };
    let mut turn = false;
    for server in &servers {
        let urls: &[String] = match &server.urls {
            IceUrls::One(u) => std::slice::from_ref(u),
            IceUrls::Many(v) => v,
        };
        if urls.is_empty() {
            return Err(IceError::Malformed("an ICE server has no URL"));
        }
        let mut has_turn = false;
        for url in urls {
            match url.split_once(':') {
                Some(("stun" | "stuns", rest)) if !rest.is_empty() => {}
                Some(("turn" | "turns", rest)) if !rest.is_empty() => has_turn = true,
                _ => return Err(IceError::Malformed("an ICE server URL is not STUN or TURN")),
            }
        }
        if has_turn {
            if server.username.as_deref().is_none_or(str::is_empty)
                || server.credential.as_deref().is_none_or(str::is_empty)
            {
                return Err(IceError::Malformed("a TURN server has no credential"));
            }
            turn = true;
        }
    }
    if turn {
        Ok(servers)
    } else {
        Err(IceError::NoTurn)
    }
}

#[cfg(test)]
#[path = "cloudflare_tests.rs"]
mod tests;
