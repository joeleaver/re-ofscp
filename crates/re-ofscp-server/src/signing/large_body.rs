//! Signed bodies larger than [`MAX_SIGNED_BODY`](super::MAX_SIGNED_BODY):
//! uploads (§5.8 `POST /api/media`), whose content digest covers the whole
//! multipart body, so the signature layer must buffer all of it before any
//! handler runs.
//!
//! Each such body is charged, as it arrives, to a provider-wide memory
//! budget (`MEDIA_BUFFER_BYTES`), and held until its response is made. A
//! body that would overdraw the budget is refused with `503` and
//! `Retry-After`, so concurrent uploads cannot exhaust memory; one over the
//! route's limit gets `413` before it is read, when it says its length, or
//! as soon as it passes the limit.
//!
//! The signature layer verifies the signer before reading such a body
//! (`Verifier::authenticate_before_body`), so only a local account can
//! hold the budget, and each account at most [`PER_HOLDER`] bodies at once
//! (`429` beyond), so one account cannot take all of it. A body must keep
//! arriving: `408` after
//! [`IDLE_TIMEOUT`] without a byte, or once it falls below
//! [`MIN_BYTES_PER_SEC`] overall.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, header::CONTENT_LENGTH};
use http_body_util::BodyExt as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout_at};

/// How many times a multipart body's size is charged: the buffered body,
/// the multipart parser's copy of it, and the parts it hands out.
pub const MULTIPART_COPIES: usize = 3;

/// Bodies one holder (a signing account) may have buffered at once.
pub const PER_HOLDER: usize = 2;

/// Longest wait for the next piece of a body.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Slowest average a body may arrive at (64 KiB/s, about 0.5 Mbit/s),
/// beyond an allowance of [`IDLE_TIMEOUT`]: a 25 MiB file has about 7
/// minutes.
pub const MIN_BYTES_PER_SEC: u64 = 64 * 1024;

/// Bytes charged per permit, so that the budget fits a semaphore whatever
/// its size.
const UNIT: usize = 1024;

/// A route whose signed bodies may exceed `MAX_SIGNED_BODY`.
#[derive(Clone)]
pub struct LargeBodyRoute {
    method: Method,
    path: &'static str,
    limit: usize,
    /// How many times a body's size is charged to the budget.
    copies: usize,
    budget: Arc<Semaphore>,
    budget_bytes: usize,
    /// Bodies being read or held, per holder.
    holders: Arc<Mutex<HashMap<String, usize>>>,
}

impl std::fmt::Debug for LargeBodyRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LargeBodyRoute")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("limit", &self.limit)
            .field("budget_bytes", &self.budget_bytes)
            .finish()
    }
}

/// Why a large body was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargeBodyError {
    /// Over the route's limit: `413`.
    TooLarge,
    /// The budget cannot hold it now: `503`.
    Busy,
    /// The body could not be read: `400`.
    Unreadable,
    /// The body stopped arriving, or arrived too slowly: `408`.
    TimedOut,
    /// The holder already has [`PER_HOLDER`] bodies in flight: `429`.
    HolderBusy,
}

/// The budget, and the holder's slot, a buffered body holds until it is
/// dropped.
#[derive(Debug)]
pub struct Held {
    _permit: Option<OwnedSemaphorePermit>,
    _slot: Slot,
}

/// One of a holder's [`PER_HOLDER`] places, given back on drop.
#[derive(Debug)]
struct Slot {
    holders: Arc<Mutex<HashMap<String, usize>>>,
    holder: String,
}

impl Slot {
    fn take(
        holders: &Arc<Mutex<HashMap<String, usize>>>,
        holder: &str,
    ) -> Result<Self, LargeBodyError> {
        let mut map = holders.lock().unwrap_or_else(PoisonError::into_inner);
        let count = map.entry(holder.to_owned()).or_insert(0);
        if *count >= PER_HOLDER {
            return Err(LargeBodyError::HolderBusy);
        }
        *count += 1;
        Ok(Self {
            holders: holders.clone(),
            holder: holder.to_owned(),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut map = self.holders.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.holder) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.holder);
            }
        }
    }
}

impl LargeBodyRoute {
    /// Multipart bodies of `method` requests to exactly `path`, up to
    /// `limit` bytes, charged [`MULTIPART_COPIES`] times to a budget of
    /// `budget_bytes`.
    pub fn new(method: Method, path: &'static str, limit: usize, budget_bytes: usize) -> Self {
        let permits = budget_bytes.div_ceil(UNIT).min(Semaphore::MAX_PERMITS);
        Self {
            method,
            path,
            limit,
            copies: MULTIPART_COPIES,
            budget: Arc::new(Semaphore::new(permits)),
            budget_bytes,
            holders: Arc::default(),
        }
    }

    /// A route for bodies of `method` requests to `path`, up to `limit`
    /// bytes, each charged `copies` times, that draws on this one's budget
    /// and holder slots: the two together hold at most `budget_bytes`, and
    /// a holder at most [`PER_HOLDER`] bodies across both.
    pub fn sharing(&self, method: Method, path: &'static str, limit: usize, copies: usize) -> Self {
        Self {
            method,
            path,
            limit,
            copies: copies.max(1),
            budget: self.budget.clone(),
            budget_bytes: self.budget_bytes,
            holders: self.holders.clone(),
        }
    }

    /// Whether a request with `method` to `path` is one of this route's.
    pub fn matches(&self, method: &Method, path: &str) -> bool {
        *method == self.method && path == self.path
    }

    /// The largest body accepted.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Read `body`, sent with `headers` by `holder` (the verified signer),
    /// charging it to the budget and to one of the holder's slots.
    pub async fn read(
        &self,
        holder: &str,
        headers: &HeaderMap,
        body: Body,
    ) -> Result<(Bytes, Held), LargeBodyError> {
        self.read_at_most(holder, headers, body, self.limit).await
    }

    /// [`Self::read`], refusing a body longer than `at_most` bytes (or than
    /// the route's limit, if that is less) as [`LargeBodyError::TooLarge`].
    pub async fn read_at_most(
        &self,
        holder: &str,
        headers: &HeaderMap,
        mut body: Body,
        at_most: usize,
    ) -> Result<(Bytes, Held), LargeBodyError> {
        let limit = at_most.min(self.limit);
        let slot = Slot::take(&self.holders, holder)?;
        let declared = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let mut held: Option<OwnedSemaphorePermit> = None;
        let mut charged_units = 0usize;
        if let Some(len) = declared {
            let len = usize::try_from(len).map_err(|_| LargeBodyError::TooLarge)?;
            if len > limit {
                return Err(LargeBodyError::TooLarge);
            }
            self.charge(&mut held, &mut charged_units, len)?;
        }
        let mut buf = Vec::with_capacity(declared.map_or(0, |n| n as usize).min(limit));
        let deadline = Instant::now() + allowance(declared.unwrap_or(limit as u64));
        loop {
            let next = (Instant::now() + IDLE_TIMEOUT).min(deadline);
            let Some(frame) = timeout_at(next, body.frame())
                .await
                .map_err(|_| LargeBodyError::TimedOut)?
            else {
                break;
            };
            let frame = frame.map_err(|_| LargeBodyError::Unreadable)?;
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            if buf.len() + chunk.len() > limit {
                return Err(LargeBodyError::TooLarge);
            }
            buf.extend_from_slice(&chunk);
            self.charge(&mut held, &mut charged_units, buf.len())?;
        }
        Ok((
            Bytes::from(buf),
            Held {
                _permit: held,
                _slot: slot,
            },
        ))
    }

    /// Hold enough of the budget for a body of `len` bytes.
    fn charge(
        &self,
        held: &mut Option<OwnedSemaphorePermit>,
        charged_units: &mut usize,
        len: usize,
    ) -> Result<(), LargeBodyError> {
        let needed = len.saturating_mul(self.copies).div_ceil(UNIT);
        if needed <= *charged_units {
            return Ok(());
        }
        let more = u32::try_from(needed - *charged_units).map_err(|_| LargeBodyError::Busy)?;
        let permit = self
            .budget
            .clone()
            .try_acquire_many_owned(more)
            .map_err(|_| LargeBodyError::Busy)?;
        match held {
            Some(h) => h.merge(permit),
            None => *held = Some(permit),
        }
        *charged_units = needed;
        Ok(())
    }
}

/// How long a body of `len` bytes may take to arrive.
fn allowance(len: u64) -> Duration {
    IDLE_TIMEOUT + Duration::from_secs(len.div_ceil(MIN_BYTES_PER_SEC))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn route(limit: usize, budget: usize) -> LargeBodyRoute {
        LargeBodyRoute::new(Method::POST, "/api/media", limit, budget)
    }

    fn sized(n: usize) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_LENGTH, HeaderValue::from(n));
        h
    }

    #[tokio::test]
    async fn bodies_within_the_limit_are_read() {
        let r = route(10_000, 1 << 20);
        let (bytes, _held) = r
            .read("alice", &sized(5000), Body::from(vec![7u8; 5000]))
            .await
            .unwrap();
        assert_eq!(bytes.len(), 5000);
        // Chunked, with no length.
        let (bytes, _held) = r
            .read("alice", &HeaderMap::new(), Body::from(vec![7u8; 9000]))
            .await
            .unwrap();
        assert_eq!(bytes.len(), 9000);
    }

    #[tokio::test]
    async fn bodies_over_the_limit_are_refused() {
        let r = route(100, 1 << 20);
        let e = r
            .read("alice", &sized(101), Body::empty())
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
        let e = r
            .read("alice", &HeaderMap::new(), Body::from(vec![0u8; 101]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
    }

    #[tokio::test]
    async fn a_body_may_be_held_to_less_than_the_limit() {
        let r = route(10_000, 1 << 20);
        let e = r
            .read_at_most("alice", &sized(101), Body::empty(), 100)
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
        let e = r
            .read_at_most("alice", &HeaderMap::new(), Body::from(vec![0u8; 101]), 100)
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
        let (bytes, _held) = r
            .read_at_most("alice", &sized(100), Body::from(vec![0u8; 100]), 100)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 100);
        // Never past the route's own limit.
        let e = r
            .read_at_most("alice", &sized(10_001), Body::empty(), usize::MAX)
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
    }

    #[tokio::test]
    async fn a_shared_route_charges_its_own_copies() {
        // Room for one 4 KiB body charged three times, or three charged once.
        let r = route(1 << 20, 12 * 1024);
        let once = r.sharing(Method::PUT, "/media/uploads/", 1 << 20, 1);
        let a = once
            .read("alice", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
        let b = once
            .read("bob", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
        let c = once
            .read("carol", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
        let e = once
            .read("dave", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::Busy);
        drop((a, b, c));
    }

    #[tokio::test]
    async fn the_budget_is_held_until_the_body_is_dropped() {
        // Room for one 4 KiB body (charged three times) at a time.
        let r = route(1 << 20, 12 * 1024);
        let first = r
            .read("alice", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
        let e = r
            .read("alice", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::Busy);
        let e = r
            .read("alice", &HeaderMap::new(), Body::from(vec![0u8; 4096]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::Busy);
        drop(first);
        r.read("alice", &sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_body_times_out() {
        let r = route(1 << 20, 1 << 20);
        let (tx, body) = body_channel();
        tx.send(vec![0u8; 10]).await.unwrap();
        // Never finished: the next piece never comes.
        let e = r.read("alice", &sized(100), body).await.unwrap_err();
        assert_eq!(e, LargeBodyError::TimedOut);
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_trickling_in_too_slowly_times_out() {
        let r = route(10 << 20, 64 << 20);
        let len = 4 * MIN_BYTES_PER_SEC as usize;
        let (tx, body) = body_channel();
        let sender = tokio::spawn(async move {
            // A byte every 20 s: never idle long, far too slow overall.
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if tx.send(vec![0u8; 1]).await.is_err() {
                    break;
                }
            }
        });
        let e = r.read("alice", &sized(len), body).await.unwrap_err();
        assert_eq!(e, LargeBodyError::TimedOut);
        sender.abort();
    }

    #[tokio::test]
    async fn each_holder_has_a_few_bodies_at_once() {
        let r = route(1 << 20, 1 << 20);
        let headers = sized(10);
        let mut kept = Vec::new();
        for _ in 0..PER_HOLDER {
            let read = r.read("alice", &headers, Body::from(vec![0u8; 10]));
            kept.push(read.await.unwrap());
        }
        let e = r
            .read("alice", &sized(10), Body::from(vec![0u8; 10]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::HolderBusy);
        // Others are not held up, and a slot comes back with its body.
        r.read("bob", &sized(10), Body::from(vec![0u8; 10]))
            .await
            .unwrap();
        kept.pop();
        r.read("alice", &sized(10), Body::from(vec![0u8; 10]))
            .await
            .unwrap();
    }

    #[test]
    fn the_allowance_grows_with_the_length() {
        assert_eq!(allowance(0), IDLE_TIMEOUT);
        let mib25 = allowance(25 << 20);
        assert_eq!(mib25, IDLE_TIMEOUT + Duration::from_secs(400));
    }

    /// A body whose pieces are sent through the returned sender; it ends
    /// when the sender is dropped.
    fn body_channel() -> (tokio::sync::mpsc::Sender<Vec<u8>>, Body) {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            let piece = rx.recv().await?;
            Some((Ok::<_, std::io::Error>(Bytes::from(piece)), rx))
        });
        (tx, Body::from_stream(stream))
    }

    #[test]
    fn routes_match_by_method_and_exact_path() {
        let r = route(1, 1);
        assert!(r.matches(&Method::POST, "/api/media"));
        assert!(!r.matches(&Method::PUT, "/api/media"));
        assert!(!r.matches(&Method::POST, "/api/media/uploads"));
    }
}
