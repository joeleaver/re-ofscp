//! Sending one queued push to each of its user's subscriptions (RFC 8030).
//!
//! Before *every* attempt, everything the push depends on is read again
//! ([`Source::payload`], the subscription's device key and its row): a retry seconds later
//! is as careful as the first try. Nothing is awaited between those reads
//! and the request but the request itself.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use futures_util::future::join_all;
use tokio::time::Instant;

use super::request::Endpoint;
use super::store::{StoredSubscription, class};
use super::{Job, Push};
use crate::notifications::store::kind;
use crate::outbound::OutboundError;

/// How long a push service keeps a push its browser is not there to take,
/// in seconds.
const TTL: &str = "86400";
/// A failing subscription is left alone this long (seconds), doubling with
/// each failure in a row up to [`COOLDOWN_MAX`].
const COOLDOWN: i64 = 30;
const COOLDOWN_MAX: i64 = 6 * 60 * 60;

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The push service took it.
    Sent,
    /// The subscription is dead (404, 410, or its device key is revoked).
    Gone,
    /// Not to be sent now, through no fault of the subscription.
    Skipped,
    /// It failed, and may work if tried again soon.
    Failed { wait: Option<u64> },
    /// It failed, and trying again soon would not help.
    Rejected,
}

impl Push {
    /// Send `job` to its user's subscriptions, at once and each in its own
    /// time, and wait for them all.
    pub(super) async fn deliver(&self, job: Job) {
        let subs = match self.store.of(&job.owner).await {
            Ok(subs) => subs,
            Err(e) => {
                tracing::error!(error = class(&e), "reading push subscriptions failed");
                return;
            }
        };
        let now = self.clock.now().unix_timestamp();
        let subs: Vec<_> = subs
            .iter()
            .filter(|s| s.vapid == self.public_key() && s.skip_until <= now)
            .collect();
        if subs.is_empty() || self.sends.check(&job.owner.to_string(), now).is_err() {
            return;
        }
        join_all(subs.into_iter().map(|s| self.send_to(&job, s))).await;
    }

    /// Send `job` to `sub`, trying again within the pace's bounds, and
    /// record what came of it.
    async fn send_to(&self, job: &Job, sub: &StoredSubscription) {
        let Some((endpoint, _)) = sub.target() else {
            tracing::error!(subscription = %sub.id, "a stored push subscription is malformed");
            return;
        };
        let start = Instant::now();
        let mut delay = self.pace.retry_delay;
        let mut attempt = 1;
        let outcome = loop {
            let outcome = self.attempt(job, sub, &endpoint).await;
            let in_time = start.elapsed() + delay + self.outbound.timeout() <= self.pace.deadline;
            let again = match outcome {
                // A service that says when to come back is not hurried.
                Outcome::Failed { wait } => wait.is_none_or(|w| w <= delay.as_secs()),
                _ => false,
            };
            if !again || !in_time || attempt >= self.pace.attempts {
                break outcome;
            }
            tokio::time::sleep(delay).await;
            attempt += 1;
            delay *= 3;
        };
        let written = match outcome {
            Outcome::Sent if sub.failures > 0 => self.store.set_failures(sub, 0, 0).await,
            Outcome::Sent | Outcome::Skipped => Ok(()),
            Outcome::Gone => self.store.delete(sub).await,
            Outcome::Failed { wait } => self.failed(sub, wait).await,
            Outcome::Rejected => self.failed(sub, None).await,
        };
        if let Err(e) = written {
            tracing::warn!(
                error = class(&e),
                subscription = %sub.id,
                "recording a push's outcome failed"
            );
        }
    }

    /// Leave `sub` alone for a while, longer after each failure in a row,
    /// and at least as long as its service asked (within the same bound).
    async fn failed(
        &self,
        sub: &StoredSubscription,
        wait: Option<u64>,
    ) -> Result<(), crate::db::DbError> {
        let failures = sub.failures.saturating_add(1);
        let asked = wait.map_or(0, |w| i64::try_from(w).unwrap_or(COOLDOWN_MAX));
        let cooldown = cooldown(failures).max(asked).min(COOLDOWN_MAX);
        let now = self.clock.now().unix_timestamp();
        self.store
            .set_failures(sub, failures, now.saturating_add(cooldown))
            .await
    }

    /// One attempt. Nothing that could identify the endpoint is logged.
    async fn attempt(&self, job: &Job, sub: &StoredSubscription, endpoint: &Endpoint) -> Outcome {
        // The slots first: whatever is waited for is waited for before the
        // checks, not after them.
        let ready = match self
            .outbound
            .ready(endpoint.authority(), endpoint.path())
            .await
        {
            Ok(ready) => ready,
            Err(e) => return self.unsent(sub, &e),
        };
        let Some(source) = self.source.get().and_then(std::sync::Weak::upgrade) else {
            return Outcome::Skipped;
        };
        let Some(payload) = source.payload(job).await else {
            return Outcome::Skipped;
        };
        match self
            .accounts
            .active_key(job.owner.handle(), &sub.key_id)
            .await
        {
            Ok(Some(_)) => {}
            Ok(None) => return Outcome::Gone,
            Err(_) => {
                tracing::error!("reading a push subscription's device key failed");
                return Outcome::Skipped;
            }
        }
        match self.store.still(sub).await {
            Ok(true) => {}
            Ok(false) => return Outcome::Skipped,
            Err(e) => {
                tracing::error!(error = class(&e), "reading a push subscription failed");
                return Outcome::Skipped;
            }
        }
        // Nothing is awaited from here to the request.
        let Some((_, recipient)) = sub.target() else {
            return Outcome::Skipped;
        };
        let body = match serde_json::to_vec(&payload) {
            Ok(json) => recipient.encrypt(&json),
            Err(e) => {
                tracing::error!(error = %e, "serializing a push failed");
                return Outcome::Skipped;
            }
        };
        let (Ok(body), Some(headers)) = (body, self.headers(job, endpoint)) else {
            tracing::error!(subscription = %sub.id, "building a push failed");
            return Outcome::Skipped;
        };
        match self.outbound.post(ready, headers, body).await {
            Ok(posted) => {
                let outcome = verdict(posted.status, posted.retry_after);
                if !matches!(outcome, Outcome::Sent | Outcome::Gone) {
                    tracing::debug!(
                        status = posted.status.as_u16(),
                        subscription = %sub.id,
                        "a push service refused a push"
                    );
                }
                outcome
            }
            Err(e) => self.unsent(sub, &e),
        }
    }

    /// What a request that got no answer means. Its error's text names the
    /// host, so only its kind is logged.
    fn unsent(&self, sub: &StoredSubscription, e: &OutboundError) -> Outcome {
        let (why, outcome) = match e {
            OutboundError::Denied(_) => ("denied by policy", Outcome::Skipped),
            OutboundError::PolicyUnknown => ("policy not loaded", Outcome::Skipped),
            OutboundError::Busy(_) => ("too many in flight", Outcome::Failed { wait: None }),
            OutboundError::Network(_) => ("network", Outcome::Failed { wait: None }),
            // Trying again would hold the slot as long again.
            OutboundError::Timeout => ("timeout", Outcome::Rejected),
            OutboundError::Refused(_) => ("address not public", Outcome::Rejected),
            OutboundError::Redirect(_) => ("redirect", Outcome::Rejected),
            OutboundError::TooLarge(_) => ("answer too large", Outcome::Rejected),
        };
        tracing::debug!(why, subscription = %sub.id, "a push was not sent");
        outcome
    }

    fn headers(&self, job: &Job, endpoint: &Endpoint) -> Option<HeaderMap> {
        let now = self.clock.now().unix_timestamp();
        let token = self
            .vapid
            .authorization(&endpoint.origin(), &self.contact, now);
        let mut token = HeaderValue::from_str(&token).ok()?;
        token.set_sensitive(true);
        let urgency = if job.kind == kind::MESSAGE {
            "normal"
        } else {
            "high"
        };
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, token);
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("aes128gcm"),
        );
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        h.insert("ttl", HeaderValue::from_static(TTL));
        h.insert("urgency", HeaderValue::from_static(urgency));
        Some(h)
    }
}

/// What a push service's answer means (RFC 8030 §5, §8.4).
fn verdict(status: StatusCode, retry_after: Option<u64>) -> Outcome {
    match status.as_u16() {
        200..=299 => Outcome::Sent,
        404 | 410 => Outcome::Gone,
        429 | 500..=599 => Outcome::Failed { wait: retry_after },
        _ => Outcome::Rejected,
    }
}

/// How long to leave a subscription alone after `failures` in a row.
fn cooldown(failures: i64) -> i64 {
    let doublings = u32::try_from(failures.clamp(1, 20) - 1).unwrap_or(0);
    (COOLDOWN << doublings).min(COOLDOWN_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        let v = |s| verdict(StatusCode::from_u16(s).unwrap(), Some(7));
        for s in [200, 201, 202] {
            assert_eq!(v(s), Outcome::Sent, "{s}");
        }
        for s in [404, 410] {
            assert_eq!(v(s), Outcome::Gone, "{s}");
        }
        for s in [429, 500, 503] {
            assert_eq!(v(s), Outcome::Failed { wait: Some(7) }, "{s}");
        }
        for s in [400, 401, 403, 413] {
            assert_eq!(v(s), Outcome::Rejected, "{s}");
        }
    }

    #[test]
    fn cooldowns_double_up_to_a_bound() {
        assert_eq!([1, 2, 3].map(cooldown), [30, 60, 120]);
        assert_eq!(
            [0, 10, 11, i64::MAX].map(cooldown),
            [30, 15_360, COOLDOWN_MAX, COOLDOWN_MAX]
        );
    }
}
