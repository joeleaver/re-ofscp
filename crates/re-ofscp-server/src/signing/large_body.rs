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

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Method, header::CONTENT_LENGTH};
use http_body_util::BodyExt as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How many times a large body's size is charged: once for the buffered
/// body and once for the parts the handler splits out of it.
const COPIES: usize = 2;

/// Bytes charged per permit, so that the budget fits a semaphore whatever
/// its size.
const UNIT: usize = 1024;

/// A route whose signed bodies may exceed `MAX_SIGNED_BODY`.
#[derive(Clone)]
pub struct LargeBodyRoute {
    method: Method,
    path: &'static str,
    limit: usize,
    budget: Arc<Semaphore>,
    budget_bytes: usize,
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
}

/// The budget a buffered body holds until it is dropped.
#[derive(Debug)]
pub struct Held {
    _permit: Option<OwnedSemaphorePermit>,
}

impl LargeBodyRoute {
    /// Bodies of `method` requests to exactly `path`, up to `limit` bytes,
    /// charged to a budget of `budget_bytes`.
    pub fn new(method: Method, path: &'static str, limit: usize, budget_bytes: usize) -> Self {
        let permits = budget_bytes.div_ceil(UNIT).min(Semaphore::MAX_PERMITS);
        Self {
            method,
            path,
            limit,
            budget: Arc::new(Semaphore::new(permits)),
            budget_bytes,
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

    /// Read `body`, sent with `headers`, charging it to the budget.
    pub async fn read(
        &self,
        headers: &HeaderMap,
        mut body: Body,
    ) -> Result<(Bytes, Held), LargeBodyError> {
        let declared = headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let mut held: Option<OwnedSemaphorePermit> = None;
        let mut charged_units = 0usize;
        if let Some(len) = declared {
            let len = usize::try_from(len).map_err(|_| LargeBodyError::TooLarge)?;
            if len > self.limit {
                return Err(LargeBodyError::TooLarge);
            }
            self.charge(&mut held, &mut charged_units, len)?;
        }
        let mut buf = Vec::with_capacity(declared.map_or(0, |n| n as usize).min(self.limit));
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| LargeBodyError::Unreadable)?;
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            if buf.len() + chunk.len() > self.limit {
                return Err(LargeBodyError::TooLarge);
            }
            buf.extend_from_slice(&chunk);
            self.charge(&mut held, &mut charged_units, buf.len())?;
        }
        Ok((Bytes::from(buf), Held { _permit: held }))
    }

    /// Hold enough of the budget for a body of `len` bytes.
    fn charge(
        &self,
        held: &mut Option<OwnedSemaphorePermit>,
        charged_units: &mut usize,
        len: usize,
    ) -> Result<(), LargeBodyError> {
        let needed = len.saturating_mul(COPIES).div_ceil(UNIT);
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
            .read(&sized(5000), Body::from(vec![7u8; 5000]))
            .await
            .unwrap();
        assert_eq!(bytes.len(), 5000);
        // Chunked, with no length.
        let (bytes, _held) = r
            .read(&HeaderMap::new(), Body::from(vec![7u8; 9000]))
            .await
            .unwrap();
        assert_eq!(bytes.len(), 9000);
    }

    #[tokio::test]
    async fn bodies_over_the_limit_are_refused() {
        let r = route(100, 1 << 20);
        let e = r.read(&sized(101), Body::empty()).await.unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
        let e = r
            .read(&HeaderMap::new(), Body::from(vec![0u8; 101]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::TooLarge);
    }

    #[tokio::test]
    async fn the_budget_is_held_until_the_body_is_dropped() {
        // Room for one 4 KiB body (charged twice) at a time.
        let r = route(1 << 20, 8 * 1024);
        let first = r
            .read(&sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
        let e = r
            .read(&sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::Busy);
        let e = r
            .read(&HeaderMap::new(), Body::from(vec![0u8; 4096]))
            .await
            .unwrap_err();
        assert_eq!(e, LargeBodyError::Busy);
        drop(first);
        r.read(&sized(4096), Body::from(vec![0u8; 4096]))
            .await
            .unwrap();
    }

    #[test]
    fn routes_match_by_method_and_exact_path() {
        let r = route(1, 1);
        assert!(r.matches(&Method::POST, "/api/media"));
        assert!(!r.matches(&Method::PUT, "/api/media"));
        assert!(!r.matches(&Method::POST, "/api/media/uploads"));
    }
}
