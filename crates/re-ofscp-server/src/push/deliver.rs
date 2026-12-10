//! Sending one queued push to each of its user's subscriptions (RFC 8030).
//!
//! Before *every* attempt, everything the push depends on is read again
//! ([`Source::payload`], the subscription's device key and its row): a retry seconds later
//! is as careful as the first try. The reads get [`CHECKS`] between them,
//! and nothing is awaited from the last of them to the request.

use std::sync::OnceLock;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use futures_util::future::join_all;
use ofscp_core::wire::PushPayload;
use tokio::time::Instant;

use super::request::Endpoint;
use super::store::{StoredSubscription, class};
use super::{CALL_ENDED_KIND, CALL_KIND, Job, Push};
use crate::notifications::store::kind;
use crate::outbound::OutboundError;

/// How long a push service keeps a push its browser is not there to take,
/// in seconds.
const TTL: &str = "86400";
/// A failing subscription is left alone this long (seconds), doubling with
/// each failure in a row up to [`COOLDOWN_MAX`].
const COOLDOWN: i64 = 30;
const COOLDOWN_MAX: i64 = 6 * 60 * 60;

/// Most time an attempt's reads get. Past it nothing is sent: what they
/// found is too old to go by.
const CHECKS: Duration = Duration::from_secs(2);

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// The push service took it.
    Sent,
    /// The subscription is dead (404, 410, or its device key is revoked).
    Gone,
    /// Not to be sent now, through no fault of the subscription.
    Skipped,
    /// We had no slot for it: no fault of the subscription.
    Busy,
    /// It failed, and may work if tried again soon.
    Failed { wait: Option<u64> },
    /// It failed, and trying again soon would not help.
    Rejected,
}

impl Push {
    /// Send `job` to its user's subscriptions, at once and each in its own
    /// time, and wait for them all.
    ///
    /// A ring-ended push neither rests nor spends the user's rate: it goes
    /// only to subscriptions that were just sent its ring push, at most one
    /// each, and a phone it misses rings on until the ring push's `TTL`.
    /// A ring push whose user rests is offered again when the rest ends,
    /// if its ring could still ring then ([`after_rest`]); any other push
    /// is dropped.
    pub(super) async fn deliver(&self, job: Job) {
        let user = job.owner.to_string();
        let lane = self.lanes.of(&job);
        let now = Instant::now();
        if !exempt(&job)
            && let Some(rest) = lane.rests.until(&user, now)
        {
            if job.kind == CALL_KIND {
                let ttl = self.source_of(&job).and_then(|s| s.ttl(&job));
                if let Some(at) = after_rest(rest, ttl, now) {
                    lane.queue.later(job, at);
                }
            }
            return;
        }
        let took = self.send(&job, &user).await;
        lane.rests.ended(&user, took, Instant::now());
    }

    /// [`Self::deliver`] without its rests. The time the slowest push
    /// service took: our own reads and waits for slots are not its user's
    /// fault.
    async fn send(&self, job: &Job, user: &str) -> Duration {
        let now = self.clock.now().unix_timestamp();
        let sends = &self.lanes.of(job).sends;
        let exempt = exempt(job);
        if !exempt && sends.peek(user, now).is_err() {
            return Duration::ZERO;
        }
        let epoch = self.nobody.epoch();
        let subs = match self.store.of(&job.owner).await {
            Ok(subs) => subs,
            Err(e) => {
                tracing::error!(error = class(&e), "reading push subscriptions failed");
                return Duration::ZERO;
            }
        };
        if subs.is_empty() {
            self.nobody.none_at(user, epoch, Instant::now());
        }
        let subs: Vec<_> = subs
            .iter()
            .filter(|s| {
                s.vapid == self.public_key() && s.skip_until <= now && !self.removals.skips(s)
            })
            .collect();
        // The push's one token of the user's rate is taken when the first of
        // its attempts is found to have something to send.
        let paid = OnceLock::new();
        let may_send = || exempt || *paid.get_or_init(|| sends.check(user, now).is_ok());
        let took = join_all(subs.into_iter().map(|s| self.send_to(job, s, &may_send))).await;
        took.into_iter().max().unwrap_or_default()
    }

    /// Send `job` to `sub`, trying again within the pace's bounds, and
    /// record what came of it. The time its service took: the requests, and
    /// the waits its failures caused.
    async fn send_to(
        &self,
        job: &Job,
        sub: &StoredSubscription,
        may_send: &(dyn Fn() -> bool + Sync),
    ) -> Duration {
        let Some((endpoint, _)) = sub.target() else {
            tracing::error!(subscription = %sub.id, "a stored push subscription is malformed");
            return Duration::ZERO;
        };
        let start = Instant::now();
        let mut took = Duration::ZERO;
        let mut delay = self.pace.retry_delay;
        let mut attempt = 1;
        let outcome = loop {
            let (outcome, request) = self.attempt(job, sub, &endpoint, may_send).await;
            took += request;
            // Waiting for a slot and the request each get the timeout.
            let longest = self.outbound.timeout() * 2 + CHECKS;
            let in_time = start.elapsed() + delay + longest <= self.pace.deadline;
            let again = match outcome {
                // A service that says when to come back is not hurried.
                Outcome::Failed { wait } => wait.is_none_or(|w| w <= delay.as_secs()),
                Outcome::Busy => true,
                _ => false,
            };
            if !again || !in_time || attempt >= self.pace.attempts {
                break outcome;
            }
            if outcome != Outcome::Busy {
                took += delay;
            }
            tokio::time::sleep(delay).await;
            attempt += 1;
            delay *= 3;
        };
        if outcome == Outcome::Sent
            && let Some(source) = self.source_of(job)
        {
            source.sent(job, &sub.id);
        }
        let written = match outcome {
            Outcome::Sent if sub.failures > 0 => self.store.set_failures(sub, 0, 0).await,
            Outcome::Sent | Outcome::Skipped | Outcome::Busy => Ok(()),
            Outcome::Gone => {
                self.removals.delete(sub).await;
                Ok(())
            }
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
        took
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

    /// One attempt, and how long its request took. Nothing that could identify the endpoint is logged.
    async fn attempt(
        &self,
        job: &Job,
        sub: &StoredSubscription,
        endpoint: &Endpoint,
        may_send: &(dyn Fn() -> bool + Sync),
    ) -> (Outcome, Duration) {
        // The slots first: whatever is waited for is waited for before the
        // checks, not after them.
        let ready = match self
            .outbound
            .ready(endpoint.authority(), endpoint.path())
            .await
        {
            Ok(ready) => ready,
            Err(e) => return (self.unsent(sub, &e), Duration::ZERO),
        };
        let payload = match tokio::time::timeout(CHECKS, self.check(job, sub)).await {
            Ok(Ok(payload)) => payload,
            Ok(Err(outcome)) => return (outcome, Duration::ZERO),
            Err(_) => {
                tracing::warn!("checking a push took too long; it is not sent");
                return (Outcome::Skipped, Duration::ZERO);
            }
        };
        if !may_send() {
            return (Outcome::Skipped, Duration::ZERO);
        }
        // Nothing is awaited from here to the request.
        let Some((_, recipient)) = sub.target() else {
            return (Outcome::Skipped, Duration::ZERO);
        };
        let body = match serde_json::to_vec(&payload) {
            Ok(json) => recipient.encrypt(&json),
            Err(e) => {
                tracing::error!(error = %e, "serializing a push failed");
                return (Outcome::Skipped, Duration::ZERO);
            }
        };
        let (Ok(body), Some(headers)) = (body, self.headers(job, endpoint)) else {
            tracing::error!(subscription = %sub.id, "building a push failed");
            return (Outcome::Skipped, Duration::ZERO);
        };
        let start = Instant::now();
        let posted = self.outbound.post(ready, headers, body).await;
        let took = start.elapsed();
        let outcome = match posted {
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
        };
        (outcome, took)
    }

    /// What `job`'s push to `sub` says, if everything allows it now.
    async fn check(&self, job: &Job, sub: &StoredSubscription) -> Result<PushPayload, Outcome> {
        let Some(source) = self.source_of(job) else {
            return Err(Outcome::Skipped);
        };
        let Some(payload) = source.payload(job).await else {
            return Err(Outcome::Skipped);
        };
        // Only an active account is pushed to: a guest past its `expiresAt`
        // is not one, revoked yet or not (§10.3, §4.8).
        let now = self.clock.now().unix_timestamp();
        let user = match self.accounts.find_user(job.owner.handle()).await {
            Ok(Some(user)) if user.is_current(now) => user,
            Ok(Some(_)) => return Err(Outcome::Skipped),
            Ok(None) => return Err(Outcome::Gone),
            Err(_) => {
                tracing::error!("reading a push subscription's account failed");
                return Err(Outcome::Skipped);
            }
        };
        match self.accounts.active_key(&user, &sub.key_id).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(Outcome::Gone),
            Err(_) => {
                tracing::error!("reading a push subscription's device key failed");
                return Err(Outcome::Skipped);
            }
        }
        match self.store.still(sub).await {
            // Last, and awaiting nothing: whether this subscription is one
            // the push goes to (a ring's device has no live connection).
            Ok(true) if source.admits(job, &sub.id, &sub.key_id) => Ok(payload),
            Ok(_) => Err(Outcome::Skipped),
            Err(e) => {
                tracing::error!(error = class(&e), "reading a push subscription failed");
                Err(Outcome::Skipped)
            }
        }
    }

    /// What a request that got no answer means. Its error's text names the
    /// host, so only its kind is logged.
    fn unsent(&self, sub: &StoredSubscription, e: &OutboundError) -> Outcome {
        let (why, outcome) = match e {
            OutboundError::Denied(_) => ("denied by policy", Outcome::Skipped),
            OutboundError::PolicyUnknown => ("policy not loaded", Outcome::Skipped),
            OutboundError::Busy(_) => ("too many in flight", Outcome::Busy),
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
        let ttl = match self.source_of(job).and_then(|s| s.ttl(job)) {
            Some(secs) => HeaderValue::from(secs),
            None => HeaderValue::from_static(TTL),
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
        h.insert("ttl", ttl);
        h.insert("urgency", HeaderValue::from_static(urgency));
        Some(h)
    }
}

/// Whether `job` is exempt from its user's rests and rate: a ring-ended
/// push ([`Push::deliver`]).
fn exempt(job: &Job) -> bool {
    job.kind == CALL_ENDED_KIND
}

/// When a ring push whose user rests until `rest` is to be offered again,
/// at `now` with `ttl` seconds of its ring left: when the rest ends, if
/// the ring may still ring then. A ring push is worth nothing once its
/// ring is over, and is checked again when its turn comes.
fn after_rest(rest: Instant, ttl: Option<u64>, now: Instant) -> Option<Instant> {
    let rings_until = now + Duration::from_secs(ttl?);
    (rest < rings_until).then_some(rest)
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
    fn a_rested_ring_push_waits_out_the_rest_within_the_ring() {
        let now = Instant::now();
        let rest = now + Duration::from_secs(5);
        assert_eq!(after_rest(rest, Some(40), now), Some(rest));
        assert_eq!(after_rest(rest, Some(5), now), None);
        assert_eq!(after_rest(rest, Some(1), now), None);
        // A ring that is not remembered.
        assert_eq!(after_rest(rest, None, now), None);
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
