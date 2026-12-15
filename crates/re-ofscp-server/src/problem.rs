//! RFC 7807 `application/problem+json` errors (spec §2.6, §7.3).
//!
//! * Every problem carries an `errorCode` from the registry in §7.3. That is
//!   the cross-provider identifier clients branch on (with `status`).
//! * `type` is `https://{our canonical authority}/problems/{errorCode}`
//!   (§2.6), and [`describe`] serves a human-readable page at that URL.
//!
//! Handlers return [`Problem`] values. Because `type` depends on the
//! configured authority, a `Problem` turns into a response in two steps: its
//! `IntoResponse` sets the status and headers and stashes itself in the
//! response extensions, and the [`render`] layer, installed once on the
//! router, writes the JSON body. A response that bypassed the layer would
//! have an empty body, which the router tests guard against.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::Authority;
use re_ofscp_types::wire::{self, ProblemDetails};

/// Content type of every error response.
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";

/// One error code this provider answers with: a §7.3 registry code (the
/// registry itself, with its statuses, is [`wire::ErrorCode`]; a test keeps
/// [`REGISTRY`] equal to it) or one of its [`EXTENSIONS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCode {
    /// The `errorCode` value.
    pub code: &'static str,
    /// The HTTP status it pairs with.
    pub status: u16,
    /// The `title`.
    pub title: &'static str,
    /// Served at the `type` URL.
    pub description: &'static str,
}

// The §7.3 registry, one constant per code.
/// `bad_request`.
pub const BAD_REQUEST: ErrorCode = ErrorCode {
    code: "bad_request",
    status: 400,
    title: "Bad Request",
    description: "The request was malformed, failed schema validation, or its body did not match X-OFSCP-Content-Digest.",
};
/// `recovery_token_invalid` (§4.1.3): one code for every unusable token.
pub const RECOVERY_TOKEN_INVALID: ErrorCode = ErrorCode {
    code: "recovery_token_invalid",
    status: 400,
    title: "Recovery Token Invalid",
    description: "The account-recovery token is unknown, expired, already used, superseded, or for an account since disabled or deleted. Request a new recovery mail.",
};
/// `unauthorized`.
pub const UNAUTHORIZED: ErrorCode = ErrorCode {
    code: "unauthorized",
    status: 401,
    title: "Unauthorized",
    description: "The request was not signed, or its signature, key, timestamp or nonce did not verify.",
};
/// `forbidden`.
pub const FORBIDDEN: ErrorCode = ErrorCode {
    code: "forbidden",
    status: 403,
    title: "Forbidden",
    description: "The caller is authenticated (or an anonymous viewer) but not allowed to do this. Never a refusal by federation policy, which is federation_denied.",
};
/// `federation_denied` (§8 *Authorization*).
pub const FEDERATION_DENIED: ErrorCode = ErrorCode {
    code: "federation_denied",
    status: 403,
    title: "Federation Denied",
    description: "This provider's federation policy refuses the caller's provider, or the provider or push host the request names. It says nothing about a membership or permission.",
};
/// `not_found`.
pub const NOT_FOUND: ErrorCode = ErrorCode {
    code: "not_found",
    status: 404,
    title: "Not Found",
    description: "No such resource, or the signer may not know that it exists.",
};
/// `conflict`.
pub const CONFLICT: ErrorCode = ErrorCode {
    code: "conflict",
    status: 409,
    title: "Conflict",
    description: "The request conflicts with current state, for example a duplicate clientMessageId.",
};
/// `call_full` (§9.3, §9.6).
pub const CALL_FULL: ErrorCode = ErrorCode {
    code: "call_full",
    status: 409,
    title: "Call Full",
    description: "Joining or moving into this call would take it past its participant limit.",
};
/// `video_limit` (§9.5).
pub const VIDEO_LIMIT: ErrorCode = ErrorCode {
    code: "video_limit",
    status: 409,
    title: "Video Limit",
    description: "This call update would take the call past its video-track limit.",
};
/// `subscription_limit`.
pub const SUBSCRIPTION_LIMIT: ErrorCode = ErrorCode {
    code: "subscription_limit",
    status: 409,
    title: "Subscription Limit",
    description: "The connection already holds the maximum number of subscriptions; unsubscribe first. Waiting does not help.",
};
/// `payload_too_large`.
pub const PAYLOAD_TOO_LARGE: ErrorCode = ErrorCode {
    code: "payload_too_large",
    status: 413,
    title: "Payload Too Large",
    description: "The request body exceeds this provider's limit.",
};
/// `too_many_requests`.
pub const TOO_MANY_REQUESTS: ErrorCode = ErrorCode {
    code: "too_many_requests",
    status: 429,
    title: "Too Many Requests",
    description: "Rate limited. Wait for Retry-After seconds; signed requests must be re-signed with a fresh timestamp and nonce.",
};
/// `internal_error`.
pub const INTERNAL_ERROR: ErrorCode = ErrorCode {
    code: "internal_error",
    status: 500,
    title: "Internal Server Error",
    description: "The provider failed unexpectedly.",
};
/// `service_unavailable`.
pub const SERVICE_UNAVAILABLE: ErrorCode = ErrorCode {
    code: "service_unavailable",
    status: 503,
    title: "Service Unavailable",
    description: "Temporarily unavailable (for example warming up after a restart). Wait for Retry-After seconds, then re-sign with a fresh timestamp and nonce and retry.",
};
/// `registration_closed` (§4.1.1).
pub const REGISTRATION_CLOSED: ErrorCode = ErrorCode {
    code: "registration_closed",
    status: 403,
    title: "Registration Closed",
    description: "This provider does not accept self-registration. Accounts are created by its administrators.",
};
/// `invite_required` (§4.1.1).
pub const INVITE_REQUIRED: ErrorCode = ErrorCode {
    code: "invite_required",
    status: 403,
    title: "Invite Required",
    description: "Registration needs a valid account invite, and none was supplied or the one supplied is not usable (unknown, expired, already used, or for a different handle).",
};

/// `dm_refused` (§6.8, §6.9; lost-conn/ofscp#70): a DM refused by the
/// recipient's block, their decline of the conversation, or their DM
/// settings. One code for all three, so a block cannot be told apart.
pub const DM_REFUSED: ErrorCode = ErrorCode {
    code: "dm_refused",
    status: 403,
    title: "DM Refused",
    description: "The recipient does not accept direct messages from you. Do not retry.",
};
/// `dm_request_pending` (§6.9; lost-conn/ofscp#70): the sender's
/// conversation with the recipient is still a message request, and this is
/// past what a request may do (more messages than the request limit, or a
/// reaction).
pub const DM_REQUEST_PENDING: ErrorCode = ErrorCode {
    code: "dm_request_pending",
    status: 403,
    title: "DM Request Pending",
    description: "Your conversation with the recipient is a message request they have not accepted; you may send no more until they do.",
};
/// `contact_refused` (§6.8; lost-conn/ofscp#70): a contact request (§6.7)
/// the recipient will not take: they blocked the requester, or hold as many
/// requests as the provider allows.
pub const CONTACT_REFUSED: ErrorCode = ErrorCode {
    code: "contact_refused",
    status: 403,
    title: "Contact Refused",
    description: "The user does not accept this contact request. Do not retry.",
};

/// Extension code (§7.3 allows extensions paired with their status): the
/// resource exists but not with this method.
pub const METHOD_NOT_ALLOWED: ErrorCode = ErrorCode {
    code: "method_not_allowed",
    status: 405,
    title: "Method Not Allowed",
    description: "The resource exists but does not support this HTTP method.",
};

/// Extension code: the request (typically its body) did not arrive in time.
pub const REQUEST_TIMEOUT: ErrorCode = ErrorCode {
    code: "request_timeout",
    status: 408,
    title: "Request Timeout",
    description: "The request body did not arrive in time. Re-sign with a fresh timestamp and nonce and retry.",
};

/// Extension code: the body's media type is not accepted here.
pub const UNSUPPORTED_MEDIA_TYPE: ErrorCode = ErrorCode {
    code: "unsupported_media_type",
    status: 415,
    title: "Unsupported Media Type",
    description: "The request body's Content-Type is not accepted by this endpoint (usually application/json is required).",
};

/// Extension code: a `Range` request names no byte of the representation.
pub const RANGE_NOT_SATISFIABLE: ErrorCode = ErrorCode {
    code: "range_not_satisfiable",
    status: 416,
    title: "Range Not Satisfiable",
    description: "The requested byte range lies outside the resource; Content-Range gives its length.",
};

/// Extension code: the resource existed and is gone for good.
pub const GONE: ErrorCode = ErrorCode {
    code: "gone",
    status: 410,
    title: "Gone",
    description: "The resource existed but has been removed permanently.",
};

/// Extension code: this provider does not implement the requested feature.
pub const NOT_IMPLEMENTED: ErrorCode = ErrorCode {
    code: "not_implemented",
    status: 501,
    title: "Not Implemented",
    description: "This provider does not implement the requested feature.",
};

/// Extension code: an upstream the provider depends on answered badly.
pub const BAD_GATEWAY: ErrorCode = ErrorCode {
    code: "bad_gateway",
    status: 502,
    title: "Bad Gateway",
    description: "An upstream service gave an invalid response.",
};

/// Extension code: an upstream the provider depends on did not answer in time.
pub const GATEWAY_TIMEOUT: ErrorCode = ErrorCode {
    code: "gateway_timeout",
    status: 504,
    title: "Gateway Timeout",
    description: "An upstream service did not answer in time.",
};

/// Codes this provider uses beyond the registry.
pub const EXTENSIONS: &[ErrorCode] = &[
    METHOD_NOT_ALLOWED,
    REQUEST_TIMEOUT,
    GONE,
    UNSUPPORTED_MEDIA_TYPE,
    RANGE_NOT_SATISFIABLE,
    NOT_IMPLEMENTED,
    BAD_GATEWAY,
    GATEWAY_TIMEOUT,
];

/// Every registered code (§7.3), in the order of [`wire::ErrorCode::REGISTRY`].
pub const REGISTRY: &[ErrorCode] = &[
    BAD_REQUEST,
    RECOVERY_TOKEN_INVALID,
    UNAUTHORIZED,
    FORBIDDEN,
    FEDERATION_DENIED,
    REGISTRATION_CLOSED,
    INVITE_REQUIRED,
    DM_REFUSED,
    DM_REQUEST_PENDING,
    CONTACT_REFUSED,
    NOT_FOUND,
    CONFLICT,
    CALL_FULL,
    VIDEO_LIMIT,
    SUBSCRIPTION_LIMIT,
    PAYLOAD_TOO_LARGE,
    TOO_MANY_REQUESTS,
    INTERNAL_ERROR,
    SERVICE_UNAVAILABLE,
];

/// Look up a registered or extension code.
pub fn lookup(code: &str) -> Option<&'static ErrorCode> {
    REGISTRY.iter().chain(EXTENSIONS).find(|c| c.code == code)
}

/// A problem response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    code: &'static ErrorCode,
    detail: Option<String>,
    retry_after: Option<u64>,
}

/// The `Retry-After` of [`Problem::guest_upgrading`]: an upgrade's re-keying
/// takes moments.
pub const GUEST_UPGRADE_RETRY_SECS: u64 = 1;

impl Problem {
    const fn new(code: &'static ErrorCode) -> Self {
        Self {
            code,
            detail: None,
            retry_after: None,
        }
    }

    /// 400 `bad_request`.
    pub fn bad_request() -> Self {
        Self::new(&BAD_REQUEST)
    }
    /// 401 `unauthorized`.
    pub fn unauthorized() -> Self {
        Self::new(&UNAUTHORIZED)
    }
    /// 403 `forbidden`. Never for a refusal by federation policy: that is
    /// [`Problem::federation_denied`].
    pub fn forbidden() -> Self {
        Self::new(&FORBIDDEN)
    }
    /// 403 `federation_denied`: every refusal by the federation allow/deny
    /// policy, and nothing else (§8 *Authorization*).
    pub fn federation_denied() -> Self {
        Self::new(&FEDERATION_DENIED)
    }
    /// 403 `dm_refused` (§7.3, lost-conn/ofscp#70; docs/decisions/0030).
    pub fn dm_refused() -> Self {
        Self::new(&DM_REFUSED)
    }
    /// 403 `dm_request_pending` (§7.3, lost-conn/ofscp#70; docs/decisions/0030).
    pub fn dm_request_pending() -> Self {
        Self::new(&DM_REQUEST_PENDING)
    }
    /// 403 `contact_refused` (§7.3, lost-conn/ofscp#70; docs/decisions/0030).
    pub fn contact_refused() -> Self {
        Self::new(&CONTACT_REFUSED)
    }
    /// 400 `recovery_token_invalid` (§4.1.3).
    pub fn recovery_token_invalid() -> Self {
        Self::new(&RECOVERY_TOKEN_INVALID)
    }
    /// 404 `not_found`.
    pub fn not_found() -> Self {
        Self::new(&NOT_FOUND)
    }
    /// 403 `registration_closed` (§4.1.1).
    pub fn registration_closed() -> Self {
        Self::new(&REGISTRATION_CLOSED)
    }

    /// 403 `invite_required` (§4.1.1).
    pub fn invite_required() -> Self {
        Self::new(&INVITE_REQUIRED)
    }
    /// 405 `method_not_allowed` (extension code).
    pub fn method_not_allowed() -> Self {
        Self::new(&METHOD_NOT_ALLOWED)
    }
    /// 408 `request_timeout` (extension code).
    pub fn request_timeout() -> Self {
        Self::new(&REQUEST_TIMEOUT)
    }
    /// 415 `unsupported_media_type` (extension code).
    pub fn unsupported_media_type() -> Self {
        Self::new(&UNSUPPORTED_MEDIA_TYPE)
    }
    /// 416 `range_not_satisfiable` (extension code). Add the
    /// `Content-Range: bytes */{length}` header.
    pub fn range_not_satisfiable() -> Self {
        Self::new(&RANGE_NOT_SATISFIABLE)
    }
    /// 409 `conflict`.
    pub fn conflict() -> Self {
        Self::new(&CONFLICT)
    }
    /// 409 `call_full` (§9.3, §9.6).
    pub fn call_full() -> Self {
        Self::new(&CALL_FULL)
    }
    /// 409 `video_limit` (§9.5).
    pub fn video_limit() -> Self {
        Self::new(&VIDEO_LIMIT)
    }
    /// 413 `payload_too_large`.
    pub fn payload_too_large() -> Self {
        Self::new(&PAYLOAD_TOO_LARGE)
    }
    /// 429 `too_many_requests` with `Retry-After`.
    pub fn too_many_requests(retry_after_secs: u64) -> Self {
        Self::new(&TOO_MANY_REQUESTS).retry_after(retry_after_secs)
    }
    /// 500 `internal_error`. Log the cause; never put it in the detail.
    pub fn internal() -> Self {
        Self::new(&INTERNAL_ERROR)
    }
    /// 503 `service_unavailable` with `Retry-After`.
    pub fn service_unavailable(retry_after_secs: u64) -> Self {
        Self::new(&SERVICE_UNAVAILABLE).retry_after(retry_after_secs)
    }

    /// 503 `service_unavailable` with `Retry-After`, for a write a guest's
    /// guard refused because an account it names is being, or has been,
    /// claimed or merged (docs/decisions/0040, *What a refused write
    /// answers*). A retry reads afresh and meets the state the upgrade
    /// left.
    pub fn guest_upgrading() -> Self {
        Self::service_unavailable(GUEST_UPGRADE_RETRY_SECS)
            .with_detail("an account this request names is being upgraded; retry shortly")
    }

    /// [`Problem::guest_upgrading`] if `e` is a guest's guard refusing a
    /// write ([`crate::db::DbError::is_guest_refusal`]).
    pub fn guest_refusal(e: &crate::db::DbError) -> Option<Self> {
        e.is_guest_refusal().then(Self::guest_upgrading)
    }

    /// 503 `service_unavailable` with no `Retry-After`: waiting will not
    /// help (for example, a feature this provider has not configured).
    pub fn service_unavailable_indefinitely() -> Self {
        Self::new(&SERVICE_UNAVAILABLE)
    }

    fn retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }

    /// Attach a human-readable explanation.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// The HTTP status.
    pub fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.code.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// The `errorCode`.
    pub fn code(&self) -> &'static str {
        self.code.code
    }

    /// The `detail`, if any.
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut res = self.status().into_response();
        let headers = res.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROBLEM_CONTENT_TYPE),
        );
        if let Some(secs) = self.retry_after {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        res.extensions_mut().insert(self);
        res
    }
}

/// Where `type` URIs point: `https://{authority}/problems/`.
#[derive(Debug, Clone)]
pub struct ProblemBase(Arc<str>);

impl ProblemBase {
    /// The base for this provider.
    pub fn new(authority: &Authority) -> Self {
        Self(Arc::from(format!("https://{authority}/problems/")))
    }

    /// The `type` URI for `code`.
    pub fn type_uri(&self, code: &str) -> String {
        format!("{}{code}", self.0)
    }
}

/// Response layer: writes the body of every [`Problem`] response, and turns
/// any *other* error response (axum's own extractor rejections, for example
/// a malformed path, JSON body or query string) into a problem too, so every
/// error leaves as `application/problem+json` (§2.6).
/// Install with `axum::middleware::map_response_with_state`.
pub async fn render(State(base): State<ProblemBase>, mut res: Response) -> Response {
    if let Some(problem) = res.extensions_mut().remove::<Problem>() {
        return write_body(&base, res, &problem);
    }
    let status = res.status();
    let already_problem = res
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(PROBLEM_CONTENT_TYPE.as_bytes()));
    if !(status.is_client_error() || status.is_server_error()) || already_problem {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let mut problem = from_status(status);
    if status.is_client_error() {
        // Rejection bodies are short plain-text explanations; keep a bounded
        // prefix as the detail, read with a deadline so a streaming error
        // body cannot hold the response. 5xx bodies are never echoed.
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            axum::body::to_bytes(body, 4096),
        )
        .await;
        if let Ok(Ok(bytes)) = read {
            let text = String::from_utf8_lossy(&bytes);
            let text = text.trim();
            if !text.is_empty() {
                problem = problem.with_detail(text.chars().take(300).collect::<String>());
            }
        }
    }
    // Keep every header the original carried (CORS, Allow, Vary, caching,
    // WWW-Authenticate, …) except those describing the body being replaced;
    // only the status, content type and body change.
    for name in [
        header::CONTENT_ENCODING,
        header::CONTENT_RANGE,
        header::CONTENT_DISPOSITION,
        header::CONTENT_LANGUAGE,
        header::ETAG,
        header::LAST_MODIFIED,
        header::TRANSFER_ENCODING,
    ] {
        parts.headers.remove(name);
    }
    parts.status = problem.status();
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_CONTENT_TYPE),
    );
    if let Some(secs) = problem.retry_after
        && !parts.headers.contains_key(header::RETRY_AFTER)
    {
        parts
            .headers
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
    write_body(&base, Response::from_parts(parts, Body::empty()), &problem)
}

/// The problem for a bare error status.
fn from_status(status: StatusCode) -> Problem {
    match status.as_u16() {
        401 => Problem::unauthorized(),
        403 => Problem::forbidden(),
        404 => Problem::not_found(),
        405 => Problem::method_not_allowed(),
        408 => Problem::request_timeout(),
        409 => Problem::conflict(),
        410 => Problem::new(&GONE),
        413 => Problem::payload_too_large(),
        415 => Problem::unsupported_media_type(),
        416 => Problem::range_not_satisfiable(),
        // Rate limits and unavailability without a known wait: a short one.
        429 => Problem::too_many_requests(1),
        501 => Problem::new(&NOT_IMPLEMENTED),
        502 => Problem::new(&BAD_GATEWAY),
        503 => Problem::service_unavailable(1),
        504 => Problem::new(&GATEWAY_TIMEOUT),
        // 400, 422 (axum's JSON data errors) and any 4xx without a code of
        // its own become 400 `bad_request`; any other 5xx becomes 500. No
        // current route produces one; a new status that matters gets a code.
        400..=499 => Problem::bad_request(),
        _ => Problem::internal(),
    }
}

fn write_body(base: &ProblemBase, mut res: Response, problem: &Problem) -> Response {
    let body = ProblemDetails {
        kind: base.type_uri(problem.code()),
        title: Some(problem.code.title.to_owned()),
        status: problem.code.status,
        error_code: Some(wire::ErrorCode::from(problem.code())),
        detail: problem.detail().map(str::to_owned),
        instance: None,
    };
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    res.headers_mut().remove(header::CONTENT_LENGTH);
    *res.body_mut() = Body::from(bytes);
    res
}

/// `GET /problems/{errorCode}`: a plain-text description of a registered
/// code (§2.6 SHOULD), `404` otherwise.
pub async fn describe(Path(code): Path<String>) -> Response {
    match lookup(&code) {
        Some(c) => (
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            format!(
                "{} ({} {})\n\n{}\n",
                c.code, c.status, c.title, c.description
            ),
        )
            .into_response(),
        None => Problem::not_found()
            .with_detail("no such error code")
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_constructor_is_registered() {
        for p in [
            Problem::bad_request(),
            Problem::unauthorized(),
            Problem::forbidden(),
            Problem::federation_denied(),
            Problem::not_found(),
            Problem::registration_closed(),
            Problem::invite_required(),
            Problem::method_not_allowed(),
            Problem::request_timeout(),
            Problem::unsupported_media_type(),
            Problem::range_not_satisfiable(),
            Problem::conflict(),
            Problem::payload_too_large(),
            Problem::too_many_requests(1),
            Problem::internal(),
            Problem::service_unavailable(1),
            Problem::dm_refused(),
            Problem::dm_request_pending(),
            Problem::contact_refused(),
        ] {
            let c = lookup(p.code()).unwrap();
            assert_eq!(p.status().as_u16(), c.status);
        }
        assert_eq!(Problem::internal().code(), "internal_error");
    }

    #[test]
    fn the_registry_is_the_specs() {
        let ours: Vec<(&str, u16)> = REGISTRY.iter().map(|c| (c.code, c.status)).collect();
        let spec: Vec<(&str, u16)> = wire::ErrorCode::REGISTRY
            .iter()
            .map(|c| (c.as_str(), c.status().unwrap()))
            .collect();
        assert_eq!(ours, spec);
        for c in EXTENSIONS {
            assert!(!wire::ErrorCode::from(c.code).is_known(), "{}", c.code);
        }
    }

    #[test]
    fn registry_codes_are_snake_case_and_unique() {
        let all: Vec<_> = REGISTRY.iter().chain(EXTENSIONS).collect();
        for (i, c) in all.iter().enumerate() {
            assert!(
                c.code
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            );
            assert!(all[i + 1..].iter().all(|o| o.code != c.code));
        }
    }

    #[test]
    fn type_uri_uses_our_authority_and_the_code_verbatim() {
        let base = ProblemBase::new(&Authority::parse_canonical("social.example").unwrap());
        assert_eq!(
            base.type_uri("service_unavailable"),
            "https://social.example/problems/service_unavailable"
        );
    }
}
