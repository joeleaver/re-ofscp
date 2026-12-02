//! `POST`s of small bodies whose answers' bodies are not wanted (Web Push,
//! docs/decisions/0024), under every rule of the outbound client.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode, header};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{OutboundClient, OutboundError, Reservation, classify, host_of};
use crate::inflight::PerKey;
use re_ofscp_types::Authority;

/// A reserved target that also holds one of the client's slots, so that
/// nothing is waited for between deciding to send and connecting
/// ([`OutboundClient::ready`]).
#[derive(Debug)]
pub struct Ready {
    reservation: Reservation,
    _permit: OwnedSemaphorePermit,
}

/// A peer's answer to a `POST`. Its body was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posted {
    /// Status (never `3xx`).
    pub status: StatusCode,
    /// `Retry-After` in seconds, when the peer gave one that way.
    pub retry_after: Option<u64>,
}

impl OutboundClient {
    /// A client for hosts that users choose, with this one's rules,
    /// connections and federation policy but
    ///
    /// - without its `allow_hosts`: the operator lets this provider reach
    ///   those internal peers, not its users. `allow_hosts` replaces them.
    /// - with its own slots, so that one kind of request cannot use up the
    ///   other's, and a deadline of at most `timeout`.
    #[must_use]
    pub fn for_user_hosts(
        &self,
        allow_hosts: &[Authority],
        (in_flight, per_target): (usize, usize),
        timeout: Duration,
    ) -> Self {
        Self {
            strict: self.strict.clone(),
            allowed: self.allowed.clone(),
            allow_hosts: allow_hosts.iter().cloned().collect(),
            allow_host_names: allow_hosts
                .iter()
                .map(|a| host_of(a.as_str()).to_owned())
                .collect(),
            slots: Arc::new(Semaphore::new(in_flight.max(1))),
            per_target: Arc::new(PerKey::new(per_target)),
            policy: self.policy.clone(),
            timeout: self.timeout.min(timeout),
            max_body: self.max_body,
        }
    }

    /// The whole-request deadline.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Check the target and take one of its slots (as [`Self::reserve`])
    /// and then one of the client's, waiting for it at most the request
    /// timeout ([`OutboundError::Busy`] after that).
    pub async fn ready(&self, authority: &Authority, path: &str) -> Result<Ready, OutboundError> {
        let reservation = self.reserve(authority, path)?;
        match tokio::time::timeout(self.timeout, self.slots.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Ok(Ready {
                reservation,
                _permit: permit,
            }),
            Ok(Err(_)) => Err(OutboundError::Network("client shut down".to_owned())),
            Err(_) => Err(OutboundError::Busy(authority.to_string())),
        }
    }

    /// `POST` `body` to the target held by `ready`, whose slots are held
    /// until this returns. The policy is checked once more first. Only the
    /// answer's head is read; the connection is dropped with any body.
    pub async fn post(
        &self,
        ready: Ready,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> Result<Posted, OutboundError> {
        // `_permit` and `_slot` stay bound (not `_`) to the end.
        let Ready {
            reservation:
                Reservation {
                    authority,
                    url,
                    _slot,
                },
            _permit,
        } = ready;
        let request = self.client_for(&authority)?.post(url);
        let sent = request.headers(headers).body(body).send();
        let res = tokio::time::timeout(self.timeout, sent)
            .await
            .map_err(|_| OutboundError::Timeout)?
            .map_err(classify)?;
        let status = res.status();
        if status.is_redirection() {
            return Err(OutboundError::Redirect(status.as_u16()));
        }
        let retry_after = res
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()?.trim().parse().ok());
        Ok(Posted {
            status,
            retry_after,
        })
    }
}
