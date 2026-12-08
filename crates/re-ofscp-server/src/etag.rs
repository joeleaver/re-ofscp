//! Strong entity tags over a response's exact bytes, and the
//! `If-None-Match` check (RFC 9110 §8.8.3, §13.1.2), for the cacheable
//! public documents: discovery (§3.1) and a user's keys (§4.6).
//!
//! A tag is the base64url of the first 16 bytes of the body's SHA-256,
//! quoted. It names those bytes exactly, so it is a strong validator only
//! while the representation is byte-for-byte stable: a document with a
//! field that moves on every request (a timestamp) must hold it still for
//! a while to make its tag worth revalidating against (`accounts/routes.rs`).

use axum::body::{Body, Bytes};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH, InvalidHeaderValue};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use crate::Problem;

/// The strong entity tag of `body`, quoted.
pub fn strong(body: &[u8]) -> Result<HeaderValue, InvalidHeaderValue> {
    let digest = Sha256::digest(body);
    HeaderValue::from_str(&format!("\"{}\"", URL_SAFE_NO_PAD.encode(&digest[..16])))
}

/// Whether the request's `If-None-Match` names `etag`: the weak comparison
/// RFC 9110 §13.1.2 prescribes for it (a `W/` prefix is ignored), and `*`
/// matches any current representation.
pub fn not_modified(etag: &HeaderValue, headers: &HeaderMap) -> bool {
    let ours = etag.as_bytes();
    headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag).as_bytes() == ours)
}

/// The answer to a `GET` of the JSON document `body`, tagged `tag` and
/// cacheable per `cache_control`: `304 Not Modified` with no body when the
/// request's `If-None-Match` names `tag`, else `200` with the body. Both
/// carry `Cache-Control` and `ETag` (RFC 9110 §15.4.5).
pub fn json_response(
    headers: &HeaderMap,
    cache_control: HeaderValue,
    tag: HeaderValue,
    body: Bytes,
) -> Response {
    if not_modified(&tag, headers) {
        return (
            StatusCode::NOT_MODIFIED,
            [(CACHE_CONTROL, cache_control), (ETAG, tag)],
        )
            .into_response();
    }
    Response::builder()
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(CACHE_CONTROL, cache_control)
        .header(ETAG, tag)
        .body(Body::from(body))
        .unwrap_or_else(|_| Problem::internal().into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_name_the_exact_bytes() {
        let a = strong(b"{\"a\":1}").unwrap();
        assert_eq!(a, strong(b"{\"a\":1}").unwrap());
        assert_ne!(a, strong(b"{\"a\":2}").unwrap());
        let text = a.to_str().unwrap();
        // Quoted, 16 bytes of base64url (22 characters).
        assert!(text.starts_with('"') && text.ends_with('"'));
        assert_eq!(text.len(), 24);
    }

    #[test]
    fn if_none_match_uses_weak_comparison() {
        let tag = strong(b"body").unwrap();
        let text = tag.to_str().unwrap().to_owned();
        let check = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(IF_NONE_MATCH, HeaderValue::from_str(v).unwrap());
            not_modified(&tag, &h)
        };
        assert!(check(&text));
        assert!(check(&format!("W/{text}")));
        assert!(check(&format!("\"other\", {text}")));
        assert!(check("*"));
        assert!(!check("\"other\""));
        assert!(!not_modified(&tag, &HeaderMap::new()));
    }
}
