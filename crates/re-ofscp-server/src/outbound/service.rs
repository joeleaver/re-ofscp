//! A client for one fixed service this provider uses, such as Cloudflare's
//! TURN credential API (docs/decisions/0028 *ICE servers and TURN*).
//!
//! The host is not named by anyone else: it is set in code or by the
//! operator, so the federation policy (which governs peers) does not apply.
//! Every transport rule of the [`OutboundClient`](super::OutboundClient)
//! does (spec §8 "Outbound requests", docs/decisions/0006):
//!
//! * `https` only, to the one configured origin; a request names only a
//!   path below it.
//! * Public addresses only, unless the config turns the address rule off
//!   (tests that stand the service up on loopback).
//! * No redirects (a `3xx` is a failure), no proxy, a whole-request
//!   deadline, a body cap, and a cap on requests in flight.
//! * TLS through rustls with the bundled Mozilla roots.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, header};
use tokio::sync::Semaphore;
use url::{Host, Url};

use super::dns::VettingResolver;
use super::{BuildError, OutboundError, OutboundResponse, addr, classify, read_capped, tls_config};

/// Limits and trust settings for a [`ServiceClient`].
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Extra trust anchors (DER) beside the Mozilla roots. Production uses
    /// none; tests add the root of a local certificate authority.
    pub extra_roots: Vec<Vec<u8>>,
    /// Whole-request deadline, including waiting for a slot and reading
    /// the body.
    pub timeout: Duration,
    /// TCP connect deadline.
    pub connect_timeout: Duration,
    /// Largest response body read; a larger one fails the request.
    pub max_body: usize,
    /// Most requests in flight at once.
    pub max_in_flight: usize,
    /// Refuse the service's address unless it is public. Only tests turn
    /// this off.
    pub public_only: bool,
}

impl ServiceConfig {
    /// Production settings: 5 s (2 s to connect), a 16 KiB body, 16 in
    /// flight, public addresses only.
    pub fn new() -> Self {
        Self {
            extra_roots: Vec::new(),
            timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            max_body: 16 * 1024,
            max_in_flight: 16,
            public_only: true,
        }
    }
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// The outbound client for one fixed `https` origin.
pub struct ServiceClient {
    client: reqwest::Client,
    origin: Url,
    slots: Arc<Semaphore>,
    timeout: Duration,
    max_body: usize,
}

impl std::fmt::Debug for ServiceClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceClient")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl ServiceClient {
    /// A client for `origin` (`https://host[:port]`, nothing after it).
    /// An IP-literal origin must be public unless `config.public_only` is
    /// off; a name is checked each time it is resolved.
    pub fn new(origin: &str, config: &ServiceConfig) -> Result<Self, BuildError> {
        let origin = Url::parse(origin).map_err(|e| BuildError(format!("{origin}: {e}")))?;
        if origin.scheme() != "https"
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err(BuildError(format!("{origin} is not a bare https origin")));
        }
        let ip = match origin.host() {
            Some(Host::Domain(_)) => None,
            Some(Host::Ipv4(ip)) => Some(ip.into()),
            Some(Host::Ipv6(ip)) => Some(ip.into()),
            None => return Err(BuildError(format!("{origin} has no host"))),
        };
        if config.public_only
            && let Some(ip) = ip
            && !addr::is_public(ip)
        {
            return Err(BuildError(format!("{origin} is a non-public address")));
        }
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config(&config.extra_roots)?)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(VettingResolver {
                public_only: config.public_only,
            }))
            .timeout(config.timeout)
            .connect_timeout(config.connect_timeout)
            .user_agent(concat!("re-ofscp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| BuildError(e.to_string()))?;
        Ok(Self {
            client,
            origin,
            slots: Arc::new(Semaphore::new(config.max_in_flight.max(1))),
            timeout: config.timeout,
            max_body: config.max_body,
        })
    }

    /// `POST` to `path` below the origin, with `headers` added and `body`
    /// (JSON) if any, reading the whole (capped) answer. Waiting for a slot
    /// counts against the deadline.
    pub async fn post(
        &self,
        path: &str,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Result<OutboundResponse, OutboundError> {
        let url = self.url(path)?;
        let send = async {
            let _slot = self
                .slots
                .acquire()
                .await
                .map_err(|_| OutboundError::Network("client shut down".to_owned()))?;
            let mut request = self
                .client
                .post(url)
                .headers(headers)
                .header(header::ACCEPT, "application/json");
            if let Some(body) = body {
                request = request
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(body);
            }
            let res = request.send().await.map_err(classify)?;
            read_capped(res, self.max_body).await
        };
        tokio::time::timeout(self.timeout, send)
            .await
            .map_err(|_| OutboundError::Timeout)?
    }

    /// `path` below the origin; only an absolute path is accepted, so a
    /// request cannot leave the origin.
    fn url(&self, path: &str) -> Result<Url, OutboundError> {
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(OutboundError::Refused(
                "service path is not absolute".to_owned(),
            ));
        }
        let url = self
            .origin
            .join(path)
            .map_err(|e| OutboundError::Refused(format!("service path: {e}")))?;
        if url.origin() == self.origin.origin() {
            Ok(url)
        } else {
            Err(OutboundError::Refused(
                "service path leaves the origin".to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(origin: &str) -> Result<ServiceClient, BuildError> {
        ServiceClient::new(origin, &ServiceConfig::new())
    }

    #[test]
    fn only_a_bare_https_origin_is_accepted() {
        assert!(client("https://rtc.live.cloudflare.com").is_ok());
        assert!(client("https://rtc.live.cloudflare.com:8443/").is_ok());
        for bad in [
            "http://rtc.live.cloudflare.com",
            "https://rtc.live.cloudflare.com/v1",
            "https://rtc.live.cloudflare.com/?a=b",
            "https://user@rtc.live.cloudflare.com",
            "not a url",
        ] {
            assert!(client(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_private_literal_origin_is_refused_unless_allowed() {
        assert!(client("https://127.0.0.1").is_err());
        assert!(client("https://[::1]").is_err());
        let config = ServiceConfig {
            public_only: false,
            ..ServiceConfig::new()
        };
        assert!(ServiceClient::new("https://127.0.0.1:9", &config).is_ok());
    }

    #[test]
    fn paths_stay_on_the_origin() {
        let c = client("https://rtc.live.cloudflare.com").unwrap();
        assert_eq!(
            c.url("/v1/a").unwrap().as_str(),
            "https://rtc.live.cloudflare.com/v1/a"
        );
        for bad in ["v1/a", "//evil.example/a", "https://evil.example/a"] {
            assert!(
                matches!(c.url(bad), Err(OutboundError::Refused(_))),
                "{bad}"
            );
        }
    }
}
