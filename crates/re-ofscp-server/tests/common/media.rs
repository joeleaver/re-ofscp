//! Uploads and attachment fetches against a provider whose media lives in
//! a [`MemoryStore`] (tests/media.rs).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use re_ofscp_server::media::store::MemoryStore;
use serde_json::Value;
use tower::ServiceExt as _;

use super::accounts::{Env, EnvOptions, env_with};
use super::groups::Party;
use super::messages::request;

/// The multipart boundary of [`form`].
pub const BOUNDARY: &str = "media-test-boundary";

/// A 2×3 PNG (signature and header; enough to sniff and size).
pub const PNG_2X3: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0,
    2, 0, 0, 0, 3, 8, 6, 0, 0, 0, 0, 0, 0, 0,
];

/// A form part.
pub struct Part {
    /// Its name.
    pub name: &'static str,
    /// Its file name and type, for a file part.
    pub file: Option<(&'static str, &'static str)>,
    /// Its bytes.
    pub bytes: Vec<u8>,
}

/// A file part.
pub fn file(name: &'static str, filename: &'static str, ct: &'static str, bytes: &[u8]) -> Part {
    Part {
        name,
        file: Some((filename, ct)),
        bytes: bytes.to_vec(),
    }
}

/// A text part.
pub fn text(name: &'static str, value: &str) -> Part {
    Part {
        name,
        file: None,
        bytes: value.as_bytes().to_vec(),
    }
}

/// A `multipart/form-data` body of `parts`.
pub fn form(parts: &[Part]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        let disposition = match p.file {
            Some((filename, ct)) => format!(
                "Content-Disposition: form-data; name=\"{}\"; filename=\"{filename}\"\r\n\
                 Content-Type: {ct}\r\n\r\n",
                p.name
            ),
            None => format!(
                "Content-Disposition: form-data; name=\"{}\"\r\n\r\n",
                p.name
            ),
        };
        out.extend_from_slice(disposition.as_bytes());
        out.extend_from_slice(&p.bytes);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// A provider storing media in a fresh [`MemoryStore`], with `vars`.
pub async fn media_env(vars: &[(&'static str, &str)]) -> (Env, Arc<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let env = env_with(EnvOptions {
        media_store: Some(store.clone()),
        vars: vars.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        ..Default::default()
    })
    .await;
    (env, store)
}

/// `POST /api/media` with `parts`, signed by `by` (or unsigned).
pub async fn upload(env: &Env, by: Option<&Party>, parts: &[Part]) -> (StatusCode, Value) {
    upload_body(env, by, form(parts)).await
}

/// `POST /api/media` with the multipart `body`.
pub async fn upload_body(env: &Env, by: Option<&Party>, body: Vec<u8>) -> (StatusCode, Value) {
    let mut req = request(env, by, "POST", "/api/media", body);
    req.headers_mut().insert(
        header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={BOUNDARY}")
            .parse()
            .unwrap(),
    );
    let (status, _, bytes) = fetch(env, req).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Send `req`: status, headers and body.
pub async fn fetch(env: &Env, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let res = env.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes.to_vec())
}

/// The path of an attachment `url` on this provider.
pub fn path_of(url: &str) -> String {
    url.strip_prefix("https://providera.com")
        .expect("an attachment URL on this provider")
        .to_owned()
}

/// An unsigned `method` of an attachment `url`, with `headers`.
pub async fn get(
    env: &Env,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut b = Request::builder()
        .method(method)
        .uri(path_of(url))
        .header("host", "providera.com");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    fetch(env, b.body(Body::empty()).unwrap()).await
}
