//! The call rate limits (§9.3 step 5, §9.9; 0028, *Rate limits*).
//!
//! * `call.join`, `call.update`, `call.decline` and a moderator's move
//!   (§9.6, charged to the mover, since each one mints `iceServers`): a
//!   token bucket per actor, burst [`ACTOR_BURST`] refilled at
//!   [`ACTOR_RATE`] a second, so opening more connections buys no more. Never keyed on the IP (§9.9:
//!   many users can share one address).
//! * Rings (§9.7, §9.9): a bucket per caller, burst [`RING_BURST`]
//!   refilled one every [`RING_INTERVAL`], taken by a `call.join` that
//!   would start a direct call ringing, after the per-actor bucket. The
//!   per caller–callee pair limit (one ringing at a time) needs no bucket:
//!   a pair is one conversation, which has at most one call here, so a
//!   second ring for the pair joins the first (0028, *Limits and abuse*).
//! * `call.signal`: a bucket per participant (`conn.rs` keeps it per
//!   connection, which is the same thing: a participation is bound to one
//!   connection, and an actor holds at most one participation).
//!
//! Refusals answer `too_many_requests` with the seconds until a token is
//! back.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ofscp_core::Actor;
use tokio::time::Instant;

/// Burst of the per-actor bucket for joins, updates and declines.
pub const ACTOR_BURST: u32 = 10;
/// Refill of the per-actor bucket, tokens a second.
pub const ACTOR_RATE: u32 = 1;
/// Burst of a caller's ring bucket (0028, *Limits and abuse*).
pub const RING_BURST: u32 = 5;
/// Refill of a caller's ring bucket: one token this often.
pub const RING_INTERVAL: Duration = Duration::from_secs(10);
/// Burst of a participant's `call.signal` bucket (§9.9).
pub const SIGNAL_BURST: u32 = 100;
/// Refill of a participant's `call.signal` bucket, tokens a second.
pub const SIGNAL_RATE: u32 = 50;
/// The largest `call.signal` frame accepted, in bytes (§9.9); a larger one
/// answers `payload_too_large`.
pub const MAX_SIGNAL_BYTES: usize = 128 * 1024;
/// The transport's message limit on a provider that hosts calls: room for
/// a `call.signal` over [`MAX_SIGNAL_BYTES`] to be read and answered with
/// `payload_too_large` (§9.9) rather than closed with `1009` (§7.1). Other
/// commands still answer to the configured limit.
pub const SIGNAL_FRAME_CEILING: usize = 2 * MAX_SIGNAL_BYTES;
/// Buckets kept before full ones are dropped (a full bucket is the same as
/// no bucket).
const PRUNE_AT: usize = 4_096;

/// A token bucket.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

/// One token bucket per actor.
#[derive(Debug)]
pub struct ActorBuckets {
    burst: f64,
    rate: f64,
    buckets: Mutex<HashMap<Actor, Bucket>>,
}

impl ActorBuckets {
    /// Buckets of `burst` tokens refilled at `rate` a second.
    pub fn new(burst: u32, rate: u32) -> Self {
        Self {
            burst: f64::from(burst),
            rate: f64::from(rate.max(1)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Buckets of `burst` tokens refilled one every `every` (at least a
    /// millisecond).
    pub fn every(burst: u32, every: Duration) -> Self {
        Self {
            burst: f64::from(burst),
            rate: 1.0 / every.max(Duration::from_millis(1)).as_secs_f64(),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take a token for `actor` at `now`: `Ok` if there was one, else the
    /// whole seconds until there is.
    pub fn take(&self, actor: &Actor, now: Instant) -> Result<(), u64> {
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if buckets.len() >= PRUNE_AT {
            let (burst, rate) = (self.burst, self.rate);
            buckets.retain(|_, b| level(b, now, burst, rate) < burst);
        }
        let b = buckets.entry(actor.clone()).or_insert(Bucket {
            tokens: self.burst,
            at: now,
        });
        b.tokens = level(b, now, self.burst, self.rate);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(self.wait(b.tokens))
        }
    }

    /// Whether `actor` has a token at `now`, as [`Self::take`] would
    /// answer, without taking it or changing anything.
    pub fn peek(&self, actor: &Actor, now: Instant) -> Result<(), u64> {
        let buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let tokens = buckets
            .get(actor)
            .map_or(self.burst, |b| level(b, now, self.burst, self.rate));
        if tokens >= 1.0 {
            Ok(())
        } else {
            Err(self.wait(tokens))
        }
    }

    /// Whole seconds until a bucket holding `tokens` (under one) has one.
    fn wait(&self, tokens: f64) -> u64 {
        // At least one second: `Retry-After` is in whole seconds.
        let wait = ((1.0 - tokens) / self.rate).ceil();
        if wait.is_finite() && wait >= 1.0 {
            // Bounded by 1 / rate: a second for the actor bucket, ten for
            // the ring bucket.
            wait as u64
        } else {
            1
        }
    }
}

/// `b`'s tokens at `now`.
fn level(b: &Bucket, now: Instant, burst: f64, rate: f64) -> f64 {
    let elapsed = now.saturating_duration_since(b.at).as_secs_f64();
    (b.tokens + elapsed * rate).min(burst)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_peek_answers_as_a_take_would_and_takes_nothing() {
        let buckets = ActorBuckets::every(RING_BURST, RING_INTERVAL);
        let alice = Actor::parse_canonical("alice@a.example").unwrap();
        let t0 = Instant::now();
        for _ in 0..RING_BURST {
            assert_eq!(buckets.peek(&alice, t0), Ok(()));
            assert_eq!(buckets.take(&alice, t0), Ok(()));
        }
        assert_eq!(buckets.peek(&alice, t0), Err(10));
        assert_eq!(buckets.peek(&alice, t0), Err(10), "a peek spends nothing");
        let t1 = t0 + RING_INTERVAL;
        assert_eq!(buckets.peek(&alice, t1), Ok(()));
        assert_eq!(buckets.peek(&alice, t1), Ok(()), "a peek spends nothing");
        assert_eq!(buckets.take(&alice, t1), Ok(()));
        assert_eq!(buckets.take(&alice, t1), Err(10));
    }

    #[test]
    fn an_actor_gets_its_burst_then_one_a_second() {
        let buckets = ActorBuckets::new(ACTOR_BURST, ACTOR_RATE);
        let alice = Actor::parse_canonical("alice@a.example").unwrap();
        let bob = Actor::parse_canonical("bob@a.example").unwrap();
        let t0 = Instant::now();
        for _ in 0..ACTOR_BURST {
            assert_eq!(buckets.take(&alice, t0), Ok(()));
        }
        assert_eq!(buckets.take(&alice, t0), Err(1));
        assert_eq!(buckets.take(&bob, t0), Ok(()), "buckets are per actor");
        let later = t0 + Duration::from_secs(1);
        assert_eq!(buckets.take(&alice, later), Ok(()));
        assert_eq!(buckets.take(&alice, later), Err(1));
    }

    #[test]
    fn a_caller_gets_five_rings_then_one_every_ten_seconds() {
        let rings = ActorBuckets::every(RING_BURST, RING_INTERVAL);
        let jane = Actor::parse_canonical("jane@a.example").unwrap();
        let t0 = Instant::now();
        for _ in 0..RING_BURST {
            assert_eq!(rings.take(&jane, t0), Ok(()));
        }
        assert_eq!(rings.take(&jane, t0), Err(10));
        assert_eq!(rings.take(&jane, t0 + Duration::from_secs(4)), Err(6));
        assert_eq!(rings.take(&jane, t0 + Duration::from_secs(10)), Ok(()));
        assert_eq!(rings.take(&jane, t0 + Duration::from_secs(10)), Err(10));
    }
}
