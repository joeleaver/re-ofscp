//! TURN credentials from a shared secret, for coturn and compatible servers
//! (the TURN REST scheme of draft-uberti-behave-turn-rest, coturn's
//! `use-auth-secret`; docs/decisions/0028 *ICE servers and TURN*).
//!
//! The user name is `<expiry>:<session>`, where `<expiry>` is the Unix time
//! the credential stops working, and the credential is
//! `base64(HMAC-SHA1(secret, username))`. The TURN server recomputes it
//! from the same secret, so nothing is stored and nothing is fetched. A
//! credential cannot be revoked: its expiry is its only bound (§9.9).

use std::net::Ipv6Addr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use ofscp_core::wire::{IceServer, IceUrls, SessionId};
use sha1::Sha1;

/// A `turn:` or `turns:` URL (RFC 7065):
/// `scheme ":" host [":" port] ["?transport=" ("udp" / "tcp")]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnUrl(String);

/// Why a string is not a [`TurnUrl`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a turn: or turns: URL ({1})")]
pub struct InvalidTurnUrl(String, &'static str);

impl TurnUrl {
    /// Accept `s` if it is a well-formed `turn:`/`turns:` URL.
    pub fn parse(s: &str) -> Result<Self, InvalidTurnUrl> {
        let bad = |why| InvalidTurnUrl(s.to_owned(), why);
        let (secure, rest) = match (s.strip_prefix("turn:"), s.strip_prefix("turns:")) {
            (Some(rest), _) => (false, rest),
            (_, Some(rest)) => (true, rest),
            _ => return Err(bad("the scheme must be turn or turns")),
        };
        let (authority, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };
        match query {
            None | Some("transport=tcp") => {}
            // RFC 7065 has no TLS over UDP: browsers refuse `turns:` with it.
            Some("transport=udp") if secure => {
                return Err(bad("turns runs over TCP, never transport=udp"));
            }
            Some("transport=udp") => {}
            Some(_) => return Err(bad("the only query is transport=udp or transport=tcp")),
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (ip, after) = v6
                .split_once(']')
                .ok_or_else(|| bad("an IPv6 host needs its closing bracket"))?;
            ip.parse::<Ipv6Addr>()
                .map_err(|_| bad("the bracketed host is not an IPv6 address"))?;
            match after {
                "" => (authority, None),
                p => (
                    authority,
                    Some(
                        p.strip_prefix(':')
                            .ok_or_else(|| bad("junk after the host"))?,
                    ),
                ),
            }
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let name_ok = host.starts_with('[')
            || (!host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'));
        if !name_ok {
            return Err(bad("the host must be a name, an IPv4 or a bracketed IPv6"));
        }
        if let Some(p) = port
            && p.parse::<u16>().ok().filter(|p| *p != 0).is_none()
        {
            return Err(bad("the port must be from 1 to 65535"));
        }
        Ok(Self(s.to_owned()))
    }

    /// The URL as configured.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Mints coturn shared-secret credentials.
#[derive(Clone)]
pub struct Coturn {
    /// HMAC-SHA1 keyed with the shared secret, cloned for each credential.
    mac: Hmac<Sha1>,
    urls: Vec<TurnUrl>,
    ttl_secs: u32,
}

impl std::fmt::Debug for Coturn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Coturn")
            .field("secret", &crate::config::Redacted(()))
            .field("urls", &self.urls)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

impl Coturn {
    /// A minter for `urls` with `secret`, each credential living
    /// `ttl_secs` seconds.
    pub fn new(secret: &str, urls: Vec<TurnUrl>, ttl_secs: u32) -> Self {
        Self {
            mac: keyed(secret.as_bytes()),
            urls,
            ttl_secs,
        }
    }

    /// The `iceServers` (§9.4) for `session` at Unix time `now`: one entry
    /// carrying every configured URL and a credential for this session that
    /// expires `ttl_secs` from now. No third-party STUN is added; a TURN
    /// server answers STUN binding requests on its own URLs.
    pub fn ice_servers(&self, session: &SessionId, now: i64) -> Vec<IceServer> {
        let expiry = now.saturating_add(i64::from(self.ttl_secs));
        let username = format!("{expiry}:{session}");
        let credential = self.credential(&username);
        vec![IceServer {
            urls: IceUrls::Many(self.urls.iter().map(|u| u.0.clone()).collect()),
            username: Some(username),
            credential: Some(credential),
        }]
    }

    /// `base64(HMAC-SHA1(secret, username))`.
    fn credential(&self, username: &str) -> String {
        let mut mac = self.mac.clone();
        mac.update(username.as_bytes());
        STANDARD.encode(mac.finalize().into_bytes())
    }
}

/// HMAC-SHA1 keyed with `secret`, built infallibly: the key is turned into
/// one SHA-1 block exactly as RFC 2104 §2 does (a key longer than a block
/// is hashed first; the result is zero-padded to the block), so the MAC is
/// the standard HMAC of any secret.
fn keyed(secret: &[u8]) -> Hmac<Sha1> {
    use hmac::digest::Digest as _;
    let mut block = hmac::digest::Key::<Hmac<Sha1>>::default();
    if secret.len() > block.len() {
        let digest = Sha1::digest(secret);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..secret.len()].copy_from_slice(secret);
    }
    <Hmac<Sha1> as hmac::digest::KeyInit>::new(&block)
}

#[cfg(test)]
#[path = "coturn_tests.rs"]
mod tests;
