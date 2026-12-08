//! Where upload bytes live: an object store holding opaque objects by key
//! (docs/decisions/0028). [`S3Store`](super::s3::S3Store) in production;
//! [`MemoryStore`] for tests.

use std::collections::HashMap;
use std::future::Future;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Mutex;

use axum::body::Body;
use bytes::Bytes;

/// Why an object-store request failed. Never carries a credential.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StoreError {
    /// The store could not be reached, timed out, or answered with an
    /// error status.
    #[error("object store unavailable: {0}")]
    Unavailable(String),
    /// The store answered something this client does not understand.
    #[error("object store answered unexpectedly: {0}")]
    Protocol(String),
}

/// An object's bytes, or the requested range of them, as a response body.
pub struct ObjectBody {
    /// The bytes.
    pub body: Body,
    /// How many bytes `body` carries.
    pub len: u64,
}

/// Boxed future returned by [`ObjectStore`] methods.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// An object store.
pub trait ObjectStore: Send + Sync {
    /// Store `bytes` at `key`, replacing anything there.
    fn put<'a>(&'a self, key: &'a str, bytes: Bytes, content_type: &'a str) -> StoreFuture<'a, ()>;

    /// The object at `key`, or the bytes `range` of it (inclusive, within
    /// its size); `None` if there is no such object.
    fn get<'a>(
        &'a self,
        key: &'a str,
        range: Option<RangeInclusive<u64>>,
    ) -> StoreFuture<'a, Option<ObjectBody>>;

    /// Delete the object at `key`; deleting a missing object succeeds.
    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()>;
}

/// Objects in process memory, lost on exit. For tests.
#[derive(Debug, Default)]
pub struct MemoryStore {
    objects: Mutex<HashMap<String, Bytes>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The keys held, sorted.
    pub fn keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.lock().keys().cloned().collect();
        keys.sort();
        keys
    }

    /// The bytes at `key`.
    pub fn bytes(&self, key: &str) -> Option<Bytes> {
        self.lock().get(key).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Bytes>> {
        // A panic while holding the lock leaves the map consistent: every
        // operation is a single insert, remove or read.
        self.objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ObjectStore for MemoryStore {
    fn put<'a>(&'a self, key: &'a str, bytes: Bytes, _ct: &'a str) -> StoreFuture<'a, ()> {
        self.lock().insert(key.to_owned(), bytes);
        Box::pin(async { Ok(()) })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
        range: Option<RangeInclusive<u64>>,
    ) -> StoreFuture<'a, Option<ObjectBody>> {
        let found = self.lock().get(key).cloned();
        Box::pin(async move {
            let Some(bytes) = found else {
                return Ok(None);
            };
            let slice = match range {
                None => bytes,
                Some(r) => {
                    let (start, end) = (*r.start(), *r.end());
                    let in_bounds = start <= end && end < bytes.len() as u64;
                    if !in_bounds {
                        return Err(StoreError::Protocol(format!(
                            "range {start}-{end} outside an object of {} bytes",
                            bytes.len()
                        )));
                    }
                    // In bounds, so both fit in usize.
                    bytes.slice(start as usize..=end as usize)
                }
            };
            Ok(Some(ObjectBody {
                len: slice.len() as u64,
                body: Body::from(slice),
            }))
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.lock().remove(key);
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;

    async fn read(b: ObjectBody) -> Vec<u8> {
        b.body.collect().await.unwrap().to_bytes().to_vec()
    }

    #[tokio::test]
    async fn memory_store_round_trips_whole_and_ranged() {
        let s = MemoryStore::new();
        s.put("k", Bytes::from_static(b"hello world"), "text/plain")
            .await
            .unwrap();
        let whole = s.get("k", None).await.unwrap().unwrap();
        assert_eq!(whole.len, 11);
        assert_eq!(read(whole).await, b"hello world");
        let part = s.get("k", Some(6..=10)).await.unwrap().unwrap();
        assert_eq!(part.len, 5);
        assert_eq!(read(part).await, b"world");
        assert!(s.get("k", Some(6..=11)).await.is_err());
        assert!(s.get("missing", None).await.unwrap().is_none());
        s.delete("k").await.unwrap();
        s.delete("k").await.unwrap();
        assert!(s.keys().is_empty());
    }
}
