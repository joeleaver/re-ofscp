//! Serving attachments (§5.8 *Serving attachments*): `GET` and `HEAD` of
//! `/media/{token}/{name}`, unsigned, from this server.
//!
//! Every response carries the headers §5.8 asks for: `Content-Disposition:
//! attachment` for types a browser would run (anything but `image/*`,
//! `video/*` and `audio/*`, and `image/svg+xml`) and `inline` otherwise; a
//! sandboxing `Content-Security-Policy` always; `X-Content-Type-Options:
//! nosniff`; `Cache-Control: private` with `immutable` (the bytes at a URL
//! never change); `Cross-Origin-Resource-Policy: cross-origin`, so other
//! providers' web clients can embed it; and `Referrer-Policy: no-referrer`,
//! so a capability URL is never sent onwards. CORS (§3.4) is added by the
//! CORS layer. Single byte ranges are served (`206`/`416`), so players can
//! seek.

use std::ops::RangeInclusive;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, IF_NONE_MATCH, IF_RANGE, RANGE, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use super::rows::MediaObject;
use super::{sniff, token};
use crate::AppState;
use crate::problem::Problem;

/// `Content-Security-Policy` of every attachment: a sandboxed document
/// that may show itself (an image or a player) and nothing else.
pub const CSP: &str =
    "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'";
/// `Cache-Control` of every attachment (§5.8: private by default; the bytes
/// at a URL never change).
pub const CACHE: &str = "private, max-age=31536000, immutable";

const CORP: HeaderName = HeaderName::from_static("cross-origin-resource-policy");

/// Characters percent-encoded in `filename*` (RFC 8187 `attr-char` kept).
const FILENAME_STAR: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

/// The path prefix of attachment URLs on this server.
pub const PREFIX: &str = "/media/";

/// Seconds a client is asked to wait when storage is unavailable.
const RETRY_SECS: u64 = 5;

/// `GET`/`HEAD /media/{token}/{name}`.
pub async fn serve(
    State(state): State<AppState>,
    Path((token, name)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    respond(&state, &token, &name, &method, &headers).await
}

async fn respond(
    state: &AppState,
    token: &str,
    name: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Response {
    let Some(media) = state.media.as_ref() else {
        return not_found();
    };
    if !token::is_token(token) {
        return not_found();
    }
    let object = match media.rows().object(token).await {
        Ok(Some(o)) if o.name == name => o,
        Ok(_) => return not_found(),
        Err(e) => {
            tracing::warn!(error = e.kind(), "reading an attachment's row failed");
            return unavailable();
        }
    };
    let size = u64::try_from(object.size).unwrap_or(0);
    let etag = etag(&object);
    let mut out = HeaderMap::new();
    common_headers(&mut out, &object, &etag);
    if etag_listed(headers, &etag) {
        return (StatusCode::NOT_MODIFIED, out).into_response();
    }
    let range = match requested_range(headers, &etag, size) {
        Ranged::Full => None,
        Ranged::Part(r) => Some(r),
        Ranged::Unsatisfiable => {
            let mut res = Problem::range_not_satisfiable().into_response();
            res.headers_mut()
                .insert(CONTENT_RANGE, header(&format!("bytes */{size}")));
            return res;
        }
    };
    let status = match &range {
        Some(r) => {
            out.insert(
                CONTENT_RANGE,
                header(&format!("bytes {}-{}/{size}", r.start(), r.end())),
            );
            StatusCode::PARTIAL_CONTENT
        }
        None => StatusCode::OK,
    };
    let len = range.as_ref().map_or(size, |r| r.end() - r.start() + 1);
    out.insert(CONTENT_LENGTH, HeaderValue::from(len));
    if method == Method::HEAD {
        return (status, out).into_response();
    }
    let body = match media.store().get(&object.object_key, range).await {
        Ok(Some(b)) if b.len == len => b.body,
        Ok(Some(_)) => {
            tracing::warn!("an attachment's stored size differs from its record");
            return unavailable();
        }
        Ok(None) => {
            tracing::warn!("an attachment's object is missing from the store");
            return not_found();
        }
        Err(e) => {
            tracing::warn!(error = %e, "reading an attachment's object failed");
            return unavailable();
        }
    };
    (status, out, Body::new(body)).into_response()
}

fn not_found() -> Response {
    Problem::not_found().into_response()
}

fn unavailable() -> Response {
    Problem::service_unavailable(RETRY_SECS)
        .with_detail("storage is unavailable")
        .into_response()
}

fn header(v: &str) -> HeaderValue {
    HeaderValue::from_str(v).unwrap_or_else(|_| HeaderValue::from_static("invalid"))
}

/// The entity tag: the content hash, base64url, quoted.
fn etag(o: &MediaObject) -> HeaderValue {
    let digest = o
        .hash
        .strip_prefix("sha-256:")
        .and_then(|h| B64.decode(h).ok())
        .map_or_else(|| o.token.clone(), |d| B64URL.encode(d));
    header(&format!("\"{digest}\""))
}

fn common_headers(h: &mut HeaderMap, o: &MediaObject, etag: &HeaderValue) {
    h.insert(CONTENT_TYPE, header(&o.mime));
    h.insert(CONTENT_DISPOSITION, header(&disposition(o)));
    h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    h.insert(CORP, HeaderValue::from_static("cross-origin"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(ETAG, etag.clone());
}

/// `Content-Disposition`: `attachment` unless browsers show the type as
/// media (§5.8), with the file name as a quoted ASCII fallback and, when
/// it has other characters, as RFC 8187 `filename*`.
pub fn disposition(o: &MediaObject) -> String {
    let kind = if sniff::shown_inline(&o.mime) {
        "inline"
    } else {
        "attachment"
    };
    let filename = if o.filename.is_empty() {
        o.name.as_str()
    } else {
        o.filename.as_str()
    };
    let ascii = token::url_name(Some(filename));
    if ascii == filename {
        format!("{kind}; filename=\"{ascii}\"")
    } else {
        let encoded = utf8_percent_encode(filename, FILENAME_STAR);
        format!("{kind}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}")
    }
}

/// Whether `If-None-Match` lists `etag` (weak comparison; `*` matches).
fn etag_listed(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t).as_bytes() == etag.as_bytes())
}

/// What part of the object to send.
#[derive(Debug, PartialEq, Eq)]
enum Ranged {
    Full,
    Part(RangeInclusive<u64>),
    Unsatisfiable,
}

/// The `Range` to honour (RFC 9110 §14): one `bytes` range, only when an
/// `If-Range` (if any) names our entity tag. Several ranges, another unit
/// or a malformed header get the whole object.
fn requested_range(headers: &HeaderMap, etag: &HeaderValue, size: u64) -> Ranged {
    let mut values = headers.get_all(RANGE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Ranged::Full;
    };
    if let Some(if_range) = headers.get(IF_RANGE)
        && if_range.as_bytes() != etag.as_bytes()
    {
        return Ranged::Full;
    }
    value
        .to_str()
        .ok()
        .and_then(|v| v.trim().strip_prefix("bytes="))
        .filter(|spec| !spec.contains(','))
        .and_then(|spec| byte_range(spec.trim(), size))
        .unwrap_or(Ranged::Full)
}

/// One `first-last`, `first-` or `-suffix` range of an object of `size`
/// bytes; `None` if malformed.
fn byte_range(spec: &str, size: u64) -> Option<Ranged> {
    let (first, last) = spec.split_once('-')?;
    let number = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let range = match (first.is_empty(), last.is_empty()) {
        (false, _) => {
            let first = number(first)?;
            let last = if last.is_empty() {
                u64::MAX
            } else {
                number(last)?
            };
            if last < first {
                return None;
            }
            if first >= size {
                return Some(Ranged::Unsatisfiable);
            }
            first..=last.min(size - 1)
        }
        (true, false) => {
            let suffix = number(last)?;
            if suffix == 0 || size == 0 {
                return Some(Ranged::Unsatisfiable);
            }
            size.saturating_sub(suffix)..=size - 1
        }
        (true, true) => return None,
    };
    Some(Ranged::Part(range))
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;
