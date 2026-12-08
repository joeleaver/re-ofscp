//! The S3-compatible object store (jkbase's, docs/decisions/0028).
//!
//! Requests are signed with [`rusty_s3`] as short presigned URLs (SigV4
//! query authentication; the payload travels over TLS unsigned) and sent
//! with our own `reqwest` + rustls stack. The endpoint is a host the
//! operator configured, not one a caller named, so the §8 outbound rules
//! for caller-named hosts do not apply; redirects are still refused and
//! every request is bounded in time.

use std::ops::RangeInclusive;
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures_util::TryStreamExt as _;
use reqwest::StatusCode;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use url::Url;

use super::config::S3Config;
use super::store::{ObjectBody, ObjectStore, StoreError, StoreFuture};

/// How long a signed request stays valid. It is sent at once.
const SIGNED_FOR: Duration = Duration::from_secs(60);
/// Connecting to the store.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for any read from the store (a download streams for as long
/// as its reader keeps reading, so it has no overall bound).
const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest a `PUT` or `DELETE` may take, start to finish.
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);

/// An S3 bucket, addressed path-style.
pub struct S3Store {
    bucket: Bucket,
    credentials: Credentials,
    http: reqwest::Client,
}

impl std::fmt::Debug for S3Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Store")
            .field("bucket", &self.bucket.name())
            .finish_non_exhaustive()
    }
}

/// Could not set up the store client.
#[derive(Debug, thiserror::Error)]
#[error("cannot set up the media object store: {0}")]
pub struct S3BuildError(String);

impl S3Store {
    /// A client for the store `config` names.
    pub fn new(config: &S3Config) -> Result<Self, S3BuildError> {
        Self::with_roots(config, &[])
    }

    /// [`Self::new`], also trusting the DER certificates `extra_roots`
    /// (tests).
    pub fn with_roots(config: &S3Config, extra_roots: &[Vec<u8>]) -> Result<Self, S3BuildError> {
        let bucket = Bucket::new(
            config.endpoint.clone(),
            UrlStyle::Path,
            config.bucket.clone(),
            config.region.clone(),
        )
        .map_err(|e| S3BuildError(e.to_string()))?;
        let tls =
            crate::outbound::tls_config(extra_roots).map_err(|e| S3BuildError(e.to_string()))?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .user_agent(concat!("re-ofscp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| S3BuildError(e.to_string()))?;
        Ok(Self {
            bucket,
            credentials: Credentials::new(
                config.access_key_id.clone(),
                config.secret_access_key.0.clone(),
            ),
            http,
        })
    }

    fn put_url(&self, key: &str) -> Url {
        self.bucket
            .put_object(Some(&self.credentials), key)
            .sign(SIGNED_FOR)
    }

    fn get_url(&self, key: &str) -> Url {
        self.bucket
            .get_object(Some(&self.credentials), key)
            .sign(SIGNED_FOR)
    }

    fn delete_url(&self, key: &str) -> Url {
        self.bucket
            .delete_object(Some(&self.credentials), key)
            .sign(SIGNED_FOR)
    }
}

/// A transport failure, without the URL (it carries a signature).
fn transport(e: &reqwest::Error) -> StoreError {
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else {
        "request failed"
    };
    StoreError::Unavailable(kind.to_owned())
}

fn status_error(op: &str, status: StatusCode) -> StoreError {
    StoreError::Unavailable(format!("{op} answered {status}"))
}

impl ObjectStore for S3Store {
    fn put<'a>(&'a self, key: &'a str, bytes: Bytes, content_type: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let send = self
                .http
                .put(self.put_url(key))
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .header(reqwest::header::CONTENT_LENGTH, bytes.len())
                .body(bytes)
                .send();
            let res = tokio::time::timeout(WRITE_TIMEOUT, send)
                .await
                .map_err(|_| StoreError::Unavailable("PUT timed out".to_owned()))?
                .map_err(|e| transport(&e))?;
            if res.status().is_success() {
                Ok(())
            } else {
                Err(status_error("PUT", res.status()))
            }
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
        range: Option<RangeInclusive<u64>>,
    ) -> StoreFuture<'a, Option<ObjectBody>> {
        Box::pin(async move {
            let mut req = self.http.get(self.get_url(key));
            if let Some(r) = &range {
                req = req.header(
                    reqwest::header::RANGE,
                    format!("bytes={}-{}", r.start(), r.end()),
                );
            }
            let res = req.send().await.map_err(|e| transport(&e))?;
            let want = if range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            match res.status() {
                StatusCode::NOT_FOUND => return Ok(None),
                s if s == want => {}
                s => return Err(status_error("GET", s)),
            }
            let len = res.content_length().ok_or_else(|| {
                StoreError::Protocol("GET answered without a Content-Length".to_owned())
            })?;
            if let Some(r) = &range
                && len != r.end() - r.start() + 1
            {
                return Err(StoreError::Protocol(format!(
                    "a ranged GET returned {len} bytes, not {}",
                    r.end() - r.start() + 1
                )));
            }
            let stream = res.bytes_stream().map_err(std::io::Error::other);
            Ok(Some(ObjectBody {
                body: Body::from_stream(stream),
                len,
            }))
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let send = self.http.delete(self.delete_url(key)).send();
            let res = tokio::time::timeout(WRITE_TIMEOUT, send)
                .await
                .map_err(|_| StoreError::Unavailable("DELETE timed out".to_owned()))?
                .map_err(|e| transport(&e))?;
            // S3 answers `204` whether or not the object existed; some
            // compatible stores answer `404` for a missing one.
            match res.status() {
                s if s.is_success() || s == StatusCode::NOT_FOUND => Ok(()),
                s => Err(status_error("DELETE", s)),
            }
        })
    }
}
