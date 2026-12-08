//! Reading the signing headers and the request-target of a signed request
//! (spec §4.4.1, §4.4.2 *Targets*, §4.5 steps 1–2).

use std::borrow::Cow;

use axum::http::{HeaderMap, Uri, header};
use re_ofscp_types::{Actor, Authority};

use super::verify::{MAX_TOKEN_LEN, RequestParts, Signer, VerifyError, headers};

/// Borrowed signing headers, straight from the request.
pub(super) struct SigHeaders<'a> {
    pub(super) signer: Signer,
    pub(super) key_id: &'a str,
    pub(super) timestamp: &'a str,
    pub(super) nonce: &'a str,
    pub(super) digest: &'a str,
    pub(super) signature: &'a str,
}

/// The request-target from the path on (§4.4.2 *Targets*): the path and
/// query as received, an empty path counting as `/` (as `uri.path()`, which
/// the canonical string uses, already does). An absolute-form
/// request-target contributes only these; an authority-form or
/// asterisk-form one has none and is `""`, which is never conforming.
pub(super) fn request_target(uri: &Uri) -> Cow<'_, str> {
    match uri.path_and_query().map(|pq| pq.as_str()) {
        Some(t) if t.starts_with('?') => Cow::Owned(format!("/{t}")),
        Some("") if uri.authority().is_some() => Cow::Borrowed("/"),
        Some(t) => Cow::Borrowed(t),
        None if uri.authority().is_some() && uri.scheme().is_some() => Cow::Borrowed("/"),
        None => Cow::Borrowed(""),
    }
}

/// The host the client addressed: the `Host` header, or the URI authority
/// (HTTP/2 `:authority`). Forwarding headers are never trusted.
pub(super) fn request_host<'a>(req: RequestParts<'a>) -> Option<&'a str> {
    let mut hosts = req.headers.get_all(header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(h), None) => h.to_str().ok(),
        (None, None) => req.uri.authority().map(|a| a.as_str()),
        _ => None,
    }
}

/// Exactly one value of `name`, as visible ASCII.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, VerifyError> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v
            .to_str()
            .map(Some)
            .map_err(|_| VerifyError::Headers("signing header is not visible ASCII")),
        (Some(_), Some(_)) => Err(VerifyError::Headers("signing header repeated")),
    }
}

fn required<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, VerifyError> {
    single(headers, name)?.ok_or(VerifyError::Headers("missing X-OFSCP-* signing header"))
}

pub(super) fn parse_headers(headers: &HeaderMap) -> Result<SigHeaders<'_>, VerifyError> {
    let actor = single(headers, headers::ACTOR)?;
    let provider = single(headers, headers::PROVIDER)?;
    let key_id = required(headers, headers::KEY_ID)?;
    let timestamp = required(headers, headers::TIMESTAMP)?;
    let nonce = required(headers, headers::NONCE)?;
    let digest = required(headers, headers::CONTENT_DIGEST)?;
    let signature = required(headers, headers::SIGNATURE)?;

    let signer =
        match (actor, provider) {
            (Some(a), None) => Signer::Actor(
                Actor::parse_canonical(a)
                    .map_err(|_| VerifyError::Headers("X-OFSCP-Actor is not a canonical actor"))?,
            ),
            (None, Some(p)) => Signer::Provider(Authority::parse_canonical(p).map_err(|_| {
                VerifyError::Headers("X-OFSCP-Provider is not a canonical authority")
            })?),
            (Some(_), Some(_)) => {
                return Err(VerifyError::Headers(
                    "send exactly one of X-OFSCP-Actor and X-OFSCP-Provider",
                ));
            }
            (None, None) => {
                return Err(VerifyError::Headers(
                    "missing X-OFSCP-Actor or X-OFSCP-Provider",
                ));
            }
        };
    for v in [key_id, nonce] {
        if v.is_empty() || v.len() > MAX_TOKEN_LEN {
            return Err(VerifyError::Headers(
                "key id or nonce has an invalid length",
            ));
        }
    }
    Ok(SigHeaders {
        signer,
        key_id,
        timestamp,
        nonce,
        digest,
        signature,
    })
}
