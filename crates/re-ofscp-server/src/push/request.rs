//! Reading push bodies (§10.3; `400`s), and the endpoints they name.

use std::fmt;

use ofscp_core::wire::{PushKeys, PushUnsubscribeRequest};
use re_ofscp_types::Authority;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::{Host, Url};

use super::encrypt::Recipient;
use crate::object_body::Object;

/// Longest endpoint. Push services' are a few hundred bytes.
pub const MAX_ENDPOINT: usize = 2048;

/// Why a body was refused. The text never repeats what was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Invalid(pub &'static str);

/// A push endpoint: an `https` URL on a canonical authority. Whoever knows
/// one can push to it, so `Debug` shows nothing of it and it has no
/// `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    authority: Authority,
    path: String,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Endpoint(<redacted>)")
    }
}

impl Endpoint {
    /// The endpoint `text` names. Its authority is canonicalized (§2.2)
    /// before anything looks at it, so every spelling of a host meets the
    /// same policy and every spelling of an endpoint is one endpoint.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        if text.len() > MAX_ENDPOINT {
            return Err(Invalid("endpoint is too long"));
        }
        let url = Url::parse(text).map_err(|_| Invalid("endpoint is not a URL"))?;
        if url.scheme() != "https" {
            return Err(Invalid("endpoint must be an https URL"));
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(Invalid("endpoint must not carry credentials or a fragment"));
        }
        // The URL's own host, after URL parsing: what would be connected to.
        let host = match url.host() {
            Some(Host::Domain(d)) => d.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(_)) | None => {
                return Err(Invalid("endpoint's host is not supported"));
            }
        };
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        let authority = Authority::canonicalize(&authority)
            .map_err(|_| Invalid("endpoint's host is not a valid authority"))?;
        let mut path = url.path().to_owned();
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }
        let endpoint = Self { authority, path };
        // URL parsing percent-encodes, so it can outgrow what was sent. The
        // same bound, so that what is stored can be read back.
        if endpoint.url().len() > MAX_ENDPOINT {
            return Err(Invalid("endpoint is too long"));
        }
        Ok(endpoint)
    }

    /// Its canonical authority.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }

    /// Its path and query.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Its origin, a VAPID token's audience (RFC 8292 §2).
    pub fn origin(&self) -> String {
        format!("https://{}", self.authority)
    }

    /// The whole URL, to store.
    pub fn url(&self) -> String {
        format!("https://{}{}", self.authority, self.path)
    }

    /// The key its subscription is stored under: its SHA-256, so that no
    /// index, and no database error about one, holds the endpoint.
    pub fn key(&self) -> String {
        data_encoding::HEXLOWER.encode(&Sha256::digest(self.url()))
    }
}

/// [`PushSubscribeRequest`](ofscp_core::wire::PushSubscribeRequest), with
/// `keys` too read only from an object.
#[derive(Deserialize)]
struct Subscribe {
    endpoint: String,
    keys: Object<PushKeys>,
}

/// Read a subscribe body: the endpoint and its keys.
pub fn subscribe_body(body: &[u8]) -> Result<(Endpoint, Recipient), Invalid> {
    let Object(Subscribe {
        endpoint,
        keys: Object(PushKeys { p256dh, auth }),
    }) = serde_json::from_slice(body)
        .map_err(|_| Invalid("the body must be {endpoint, keys: {p256dh, auth}}"))?;
    let endpoint = Endpoint::parse(&endpoint)?;
    let recipient = Recipient::parse(&p256dh, &auth).ok_or(Invalid(
        "keys must be an uncompressed P-256 point and a 16-byte secret, base64url",
    ))?;
    Ok((endpoint, recipient))
}

/// Read an unsubscribe body: the endpoint.
pub fn unsubscribe_body(body: &[u8]) -> Result<Endpoint, Invalid> {
    let Object(PushUnsubscribeRequest { endpoint }) =
        serde_json::from_slice(body).map_err(|_| Invalid("the body must be {endpoint}"))?;
    Endpoint::parse(&endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_an_endpoint_is_one() {
        let one = Endpoint::parse("https://push.example/a/b?c=d").unwrap();
        assert_eq!(one.authority().as_str(), "push.example");
        assert_eq!(one.path(), "/a/b?c=d");
        assert_eq!(one.origin(), "https://push.example");
        assert_eq!(one.key().len(), 64);
        for same in [
            "https://PUSH.example:443/a/b?c=d",
            "HTTPS://push.example/x/../a/b?c=d",
        ] {
            assert_eq!(Endpoint::parse(same).unwrap().key(), one.key(), "{same}");
        }
        for other in [
            "https://push.example:8443/a/b?c=d",
            "https://push.example/a/b",
            "https://push.example/a/B?c=d",
        ] {
            assert_ne!(Endpoint::parse(other).unwrap().key(), one.key(), "{other}");
        }
        // One that outgrows the bound once encoded is refused, not stored.
        let grows = format!("https://push.example/{}", "\u{e9}".repeat(500));
        assert!(grows.len() < MAX_ENDPOINT);
        assert!(Endpoint::parse(&grows).is_err());
        // What is stored reads back as itself.
        assert_eq!(Endpoint::parse(&one.url()).unwrap(), one);
        // A numeric host is the address it denotes.
        let ip = Endpoint::parse("https://2130706433/x").unwrap();
        assert_eq!(ip.authority().as_str(), "127.0.0.1");
    }

    #[test]
    fn what_is_not_an_endpoint() {
        let long = format!("https://push.example/{}", "x".repeat(MAX_ENDPOINT));
        for bad in [
            "",
            "/relative",
            "http://push.example/x",
            "wss://push.example/x",
            "file:///etc/passwd",
            "https://user@push.example/x",
            "https://user:pw@push.example/x",
            "https://push.example/x#frag",
            "https://[::1]/x",
            "https:///",
            "https://push_example/x y",
            &long,
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nothing_shows_the_endpoint() {
        let e = Endpoint::parse("https://push.example/capability").unwrap();
        let shown = format!("{e:?}");
        assert!(!shown.contains("capability") && !shown.contains("push.example"));
        let err = unsubscribe_body(br#"{"endpoint":"http://push.example/capability"}"#);
        assert!(!err.unwrap_err().to_string().contains("capability"));
    }

    #[test]
    fn bodies() {
        for bad in ["", "[]", "{}", r#"{"endpoint":1}"#] {
            assert!(unsubscribe_body(bad.as_bytes()).is_err(), "{bad}");
            assert!(subscribe_body(bad.as_bytes()).is_err(), "{bad}");
        }
        // An object, though serde alone would read these from an array.
        let keys = serde_json::json!({
            "p256dh": "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
            "auth": "BTBZMqHH6r4Tts7J_aSIgg",
        });
        let e = "https://push.example/a";
        let read = |v: serde_json::Value| subscribe_body(v.to_string().as_bytes());
        assert!(read(serde_json::json!({ "endpoint": e, "keys": keys })).is_ok());
        assert!(read(serde_json::json!([e, keys])).is_err());
        let array = serde_json::json!([keys["p256dh"], keys["auth"]]);
        assert!(read(serde_json::json!({ "endpoint": e, "keys": array })).is_err());
        assert!(unsubscribe_body(br#"["https://push.example/a"]"#).is_err());
        // Unknown members are ignored.
        let body = br#"{"endpoint":"https://push.example/a","expirationTime":null}"#;
        assert!(unsubscribe_body(body).is_ok());
    }
}
