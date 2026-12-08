//! OFSCP request signing (spec §4.4–§4.6, §7.1, §8.1).
//!
//! * [`canonical`]: byte-exact canonical strings and Ed25519 sign/verify,
//!   re-exported from [`ofscp_core::signing`].
//! * [`keys`]: how the verifier finds signers' public keys.
//! * [`verify`]: the §4.5 verification pipeline.
//! * [`ws`]: the WebSocket `authenticate` handshake (§7.1) and re-confirming
//!   the key of a live connection.
//! * [`authenticate`]: middleware that verifies any request carrying
//!   `X-OFSCP-*` headers and exposes the result to handlers via
//!   [`Authenticated`].
//!
//! A request with **no** signing headers passes through anonymously (public
//! endpoints such as discovery). A request with **any** signing header must
//! verify completely, or it is rejected; a half-signed request is never
//! treated as anonymous. Nor is a provider-signed one: no route accepts
//! provider signatures, so it is answered `403` (denied provider) or `401`
//! on every route, discovery, the keys endpoint and the `/api/ws` upgrade
//! included (§8 *Authorization*, lost-conn/ofscp#42). An unsigned upgrade
//! passes through and authenticates inside the socket (§7.1); see
//! docs/decisions/0021.

pub mod canonical;
pub mod keys;
pub mod large_body;
mod parse;
pub mod verify;
pub mod ws;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use re_ofscp_types::{Actor, Authority};

pub use keys::{
    KeyError, KeyFuture, KeyResolver, Lifetime, ReconfirmFuture, Reconfirmed, Requester, Resolved,
    StaticKeys, classify,
};
pub use verify::{
    Clock, Precheck, RequestParts, Signer, SystemClock, Verified, Verifier, VerifyError,
};
pub use ws::{WsAuthenticate, WsPrecheck, WsVerified};

pub use large_body::{LargeBodyError, LargeBodyRoute};

use crate::client::{Peer, client_keys_by};
use crate::problem::Problem;

/// Where the verifier reports the providers it has federated with: called
/// with the home provider of every remote actor whose signature verifies
/// (signed HTTP and the WebSocket handshake alike), after the federation
/// policy permitted it and the nonce was recorded. Called on the request
/// path, so it must return at once (docs/decisions/0034).
pub trait PeerSink: Send + Sync {
    /// A remote actor of `provider` just verified.
    fn verified(&self, provider: &Authority);
}

/// Largest request body the signature layer will buffer (it must hash the
/// whole body before any handler runs). Larger bodies get `413`.
pub const MAX_SIGNED_BODY: usize = 1024 * 1024;

/// How long the signature layer waits for a signed body to arrive. Slower
/// bodies get `408`, so a connection cannot pin a precheck (and its memory)
/// indefinitely. Correctness does not depend on this: the nonce is recorded
/// against a fresh clock reading (see `Verifier::complete`).
pub const SIGNED_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The state of the [`authenticate`] layer.
#[derive(Clone)]
pub struct SignatureLayer {
    verifier: Arc<Verifier>,
    /// `CLIENT_IP_HEADER`: how to tell clients apart, so the remote key
    /// fetches a request causes are charged to the client that sent it.
    client_ip_header: Option<String>,
    /// The route whose signed bodies may be larger (`POST /api/media`).
    large_body: Option<LargeBodyRoute>,
    /// Paths under which attachments are served (`/media/`): a request
    /// for one addressed to a host other than ours is not a signed request
    /// (§5.8 *Serving attachments*).
    attachments: Option<&'static str>,
}

impl SignatureLayer {
    /// Verify with `verifier`, identifying clients as `client::client_key`
    /// does with `client_ip_header`.
    pub fn new(verifier: Arc<Verifier>, client_ip_header: Option<String>) -> Self {
        Self {
            verifier,
            client_ip_header,
            large_body: None,
            attachments: None,
        }
    }

    /// Accept signed bodies up to `route`'s limit on `route`, charged to
    /// its budget.
    #[must_use]
    pub fn large_body(mut self, route: LargeBodyRoute) -> Self {
        self.large_body = Some(route);
        self
    }

    /// Serve attachments under `prefix` (ending in `/`): a request there
    /// addressed to another host ignores its `X-OFSCP-*` headers, as §5.8
    /// requires of a host that is not the provider's own authority.
    #[must_use]
    pub fn attachments(mut self, prefix: &'static str) -> Self {
        self.attachments = Some(prefix);
        self
    }

    /// Whether `req` is an attachment request to a host other than ours.
    fn foreign_attachment_request(&self, req: &Request) -> bool {
        self.attachments
            .is_some_and(|prefix| req.uri().path().starts_with(prefix))
            && !self.verifier.addressed_home(RequestParts {
                method: req.method(),
                uri: req.uri(),
                headers: req.headers(),
            })
    }
}

/// Middleware: verify signed requests, pass unsigned ones through.
///
/// Steps 1–4 (headers, host, timestamp, replay) run before the body is read,
/// so a request that fails them costs no buffering. On a large-body route
/// steps 6–7 do too (see [`authenticate_large`]).
pub async fn authenticate(
    State(layer): State<SignatureLayer>,
    req: Request,
    next: Next,
) -> Response {
    let verifier = &layer.verifier;
    if !verify::headers::ALL
        .iter()
        .any(|h| req.headers().contains_key(*h))
        || layer.foreign_attachment_request(&req)
    {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let client = client_keys_by(
        layer.client_ip_header.as_deref(),
        &parts.headers,
        &Peer::from_parts(&parts),
    );
    let requester = Requester::within(client.key, client.network);
    let request = RequestParts {
        method: &parts.method,
        uri: &parts.uri,
        headers: &parts.headers,
    };
    let pre = match verifier.precheck(request) {
        Ok(pre) => pre,
        Err(e) => return reject(&e, parts.uri.path()),
    };
    if let Some(route) = layer
        .large_body
        .as_ref()
        .filter(|r| r.matches(&parts.method, parts.uri.path()))
    {
        return authenticate_large(verifier, route, pre, parts, body, &requester, next).await;
    }
    let read = tokio::time::timeout(SIGNED_BODY_TIMEOUT, read_small(body)).await;
    let Ok(read) = read else {
        return Problem::request_timeout()
            .with_detail("the signed request body did not arrive in time")
            .into_response();
    };
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(problem) => return problem.into_response(),
    };
    let request = RequestParts {
        method: &parts.method,
        uri: &parts.uri,
        headers: &parts.headers,
    };
    match verifier.complete(pre, request, &bytes, &requester).await {
        Ok(verified) => {
            let mut req = Request::from_parts(parts, Body::from(bytes));
            req.extensions_mut().insert(verified);
            next.run(req).await
        }
        Err(e) => reject(&e, parts.uri.path()),
    }
}

/// A large-body route (`POST /api/media`): the signer is verified, and
/// must be a local account, *before* the body is read, so nobody else can
/// make the provider buffer anything; the body's digest is checked once it
/// has arrived. The body's share of the budget is held until the response
/// is made.
async fn authenticate_large(
    verifier: &Verifier,
    route: &LargeBodyRoute,
    pre: Precheck,
    parts: Parts,
    body: Body,
    requester: &Requester,
    next: Next,
) -> Response {
    let request = RequestParts {
        method: &parts.method,
        uri: &parts.uri,
        headers: &parts.headers,
    };
    let verified = match verifier
        .authenticate_before_body(pre.clone(), request, requester)
        .await
    {
        Ok(verified) => verified,
        Err(e) => return reject(&e, parts.uri.path()),
    };
    let holder = verified.actor.to_string();
    let (bytes, held) = match route.read(&holder, &parts.headers, body).await {
        Ok(read) => read,
        Err(e) => return large_body_problem(e, route.limit()).into_response(),
    };
    if let Err(e) = Verifier::check_digest(&pre, &bytes) {
        return reject(&e, parts.uri.path());
    }
    let held = HeldBody {
        _held: Arc::new(held),
    };
    let mut req = Request::from_parts(parts, Body::from(bytes));
    req.extensions_mut().insert(verified);
    req.extensions_mut().insert(held.clone());
    let res = next.run(req).await;
    drop(held);
    res
}

/// A large body's share of the budget, as a request extension: the
/// handler keeps a clone for as long as it still holds the body's bytes
/// (past the response, if the client goes away while it works), and the
/// share comes back when the last clone is dropped.
#[derive(Debug, Clone)]
pub struct HeldBody {
    _held: Arc<large_body::Held>,
}

/// Buffer a signed body of at most [`MAX_SIGNED_BODY`] bytes.
async fn read_small(body: Body) -> Result<axum::body::Bytes, Problem> {
    to_bytes(body, MAX_SIGNED_BODY).await.map_err(|e| {
        let too_large = std::error::Error::source(&e)
            .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
        if too_large {
            Problem::payload_too_large().with_detail(format!(
                "signed bodies are limited to {MAX_SIGNED_BODY} bytes"
            ))
        } else {
            Problem::bad_request().with_detail("could not read request body")
        }
    })
}

/// Seconds a client is asked to wait when the upload budget is spent.
const BUSY_RETRY_SECS: u64 = 5;

/// The problem answering a large body that was not read.
pub(crate) fn large_body_problem(e: LargeBodyError, limit: usize) -> Problem {
    match e {
        LargeBodyError::TooLarge => Problem::payload_too_large()
            .with_detail(format!("this request's body is limited to {limit} bytes")),
        LargeBodyError::Busy => Problem::service_unavailable(BUSY_RETRY_SECS)
            .with_detail("too many uploads are in progress; try again shortly"),
        LargeBodyError::Unreadable => {
            Problem::bad_request().with_detail("could not read request body")
        }
        LargeBodyError::HolderBusy => Problem::too_many_requests(BUSY_RETRY_SECS)
            .with_detail("you already have uploads in progress; finish one first"),
        LargeBodyError::TimedOut => Problem::request_timeout()
            .with_detail("the request body stopped arriving, or arrived too slowly"),
    }
}

fn reject(e: &VerifyError, path: &str) -> Response {
    let path = crate::logpath::loggable(path);
    tracing::info!(reason = %e, path = %path, "rejected signed request");
    Problem::from(e.clone()).into_response()
}

/// Extractor: the request was signed and verified. `401` otherwise.
#[derive(Debug, Clone)]
pub struct Authenticated(pub Verified);

impl<S: Send + Sync> FromRequestParts<S> for Authenticated {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Verified>()
            .cloned()
            .map(Self)
            .ok_or_else(|| {
                Problem::unauthorized().with_detail("this endpoint requires a signed request")
            })
    }
}

/// Extractor: the verified signature if the request was signed, `None` if
/// it carried no signature headers at all. A request whose signature fails
/// verification never gets this far: the middleware answers it `401`.
/// For reads that admit anonymous viewers (§6.1 `public`).
#[derive(Debug, Clone)]
pub struct MaybeAuthenticated(pub Option<Verified>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeAuthenticated {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<Verified>().cloned()))
    }
}

impl Authenticated {
    /// The signing actor. Only actors are ever verified: a provider
    /// signature was already answered `403` or `401` by the middleware
    /// (lost-conn/ofscp#42).
    pub fn actor(&self) -> &Actor {
        &self.0.actor
    }

    /// The signing actor, required to be a local account of `home`. Remote
    /// actors are refused with `403` (§4.7, security requirement 1): a remote
    /// `alice@elsewhere` is never treated as local `alice`.
    pub fn local_actor(&self, home: &Authority) -> Result<&Actor, Problem> {
        let actor = self.actor();
        if actor.is_local_to(home) {
            Ok(actor)
        } else {
            Err(Problem::forbidden().with_detail("this endpoint is for local accounts only"))
        }
    }
}
