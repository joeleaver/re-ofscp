//! HTTP endpoints for contacts (spec §6.7; docs/decisions/0030).
//!
//! | Route | Auth | Answers |
//! | --- | --- | --- |
//! | `GET /api/me/contacts` | signed, local actor | `200` |
//! | `POST /api/me/contacts` | signed, local actor | `201`, `200`, `400`, `403`, `404`, `409`, `429`, `503` |
//! | `POST /api/me/contacts/{userRef}/accept` | signed, local actor | `200`, `400`, `403`, `404`, `429`, `503` |
//! | `DELETE /api/me/contacts/{userRef}` | signed, local actor | `204`, `400` |
//! | `POST /api/federation/contacts` | user-signed, local or remote | `201`, `200`, `204`, `400`, `403`, `404`, `409`, `429` |
//!
//! On the `/api/me` routes remote signers are refused with `403` before
//! anything else (security requirement 1).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use ofscp_core::wire::{Contact, ContactsResponse};
use re_ofscp_types::Actor;

use super::{Change, ContactError, request};
use crate::AppState;
use crate::problem::Problem;
use crate::profiles::user_ref;
use crate::signing::Authenticated;

/// Largest body: an actor or two and an action, with room for extension
/// fields.
pub const BODY_LIMIT: usize = 4 * 1024;
/// `Retry-After` while the federation policy is not loaded.
const POLICY_RETRY_SECS: u64 = 5;

/// The contact routes.
pub fn router() -> axum::Router<AppState> {
    let limit = || axum::extract::DefaultBodyLimit::max(BODY_LIMIT);
    axum::Router::new()
        .route("/api/me/contacts", get(list).post(create).layer(limit()))
        .route(
            "/api/me/contacts/{user_ref}/accept",
            post(accept).layer(limit()),
        )
        .route("/api/me/contacts/{user_ref}", delete(remove))
        .route("/api/federation/contacts", post(federation).layer(limit()))
}

impl From<ContactError> for Problem {
    fn from(e: ContactError) -> Self {
        let detail = e.to_string();
        let p = match e {
            ContactError::Invalid(_) => Problem::bad_request(),
            ContactError::Forbidden(_) => Problem::forbidden(),
            ContactError::Denied(_) => Problem::federation_denied(),
            ContactError::PolicyUnknown => Problem::service_unavailable(POLICY_RETRY_SECS),
            ContactError::Refused => Problem::contact_refused(),
            ContactError::NotFound(_) => Problem::not_found(),
            ContactError::Blocking | ContactError::Limit(_) | ContactError::Contended => {
                Problem::conflict()
            }
            ContactError::RateLimited(l) => Problem::too_many_requests(l.retry_after),
            ContactError::Db(e) if e.is_guest_refusal() => return Problem::guest_upgrading(),
            ContactError::TooMany(_) | ContactError::Db(_) | ContactError::Rel(_) => {
                tracing::error!(error = %detail, "contact operation failed");
                return Problem::internal();
            }
        };
        p.with_detail(detail)
    }
}

fn bad_request(e: request::Invalid) -> Problem {
    Problem::bad_request().with_detail(e.0)
}

/// The user a `{userRef}` segment names (§2.2: a bare handle, an actor or
/// a user object URI), or `400`.
fn path_user(raw: &str, state: &AppState) -> Result<Actor, Problem> {
    user_ref::resolve_actor(raw, &state.config.domain).ok_or_else(|| {
        Problem::bad_request()
            .with_detail("`userRef` must be a handle, an actor or a user object URI")
    })
}

/// `GET /api/me/contacts`.
pub async fn list(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<ContactsResponse>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let contacts = state.contacts.list(actor).await?;
    Ok(Json(ContactsResponse {
        contacts,
        metadata: Vec::new(),
    }))
}

/// `POST /api/me/contacts`: `201` with a new request, `200` with an
/// existing or crossed one (spec Q108–Q111).
pub async fn create(
    State(state): State<AppState>,
    auth: Authenticated,
    body: Bytes,
) -> Result<(StatusCode, Json<Contact>), Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let user = request::create_body(&body).map_err(bad_request)?;
    let now = state.verifier.now();
    state.contacts.throttle(actor, now)?;
    let (row, created) = state
        .contacts
        .local(actor, &user, Change::Request, now)
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(state.contacts.view_of(&row, actor)?)))
}

/// `POST /api/me/contacts/{userRef}/accept`.
pub async fn accept(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<Json<Contact>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let user = path_user(&raw, &state)?;
    let now = state.verifier.now();
    state.contacts.throttle(actor, now)?;
    let (row, _) = state
        .contacts
        .local(actor, &user, Change::Accept, now)
        .await?;
    Ok(Json(state.contacts.view_of(&row, actor)?))
}

/// `DELETE /api/me/contacts/{userRef}`: `204` whether or not there was a
/// row (spec Q108–Q111).
pub async fn remove(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<StatusCode, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let user = path_user(&raw, &state)?;
    state.contacts.remove(actor, &user).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/federation/contacts` (§6.7 *Answers*): a `request` answers
/// `201` when it records a new entry and `200` when crossed or repeated,
/// an `accept` `200`, each with `to`'s `Contact`; a `remove` `204`.
pub async fn federation(
    State(state): State<AppState>,
    auth: Authenticated,
    body: Bytes,
) -> Result<Response, Problem> {
    let event = request::event_body(&body).map_err(bad_request)?;
    let now = state.verifier.now();
    let signer = auth.actor();
    // Throttled on the verified signer before any other check, the
    // `from` check included: `from` is only a claim in the body, so the
    // signer is the one identity a limit can be keyed on, and counting
    // every event it sends, refused ones too, bounds what a remote
    // provider's users can make this one do (and probe, e.g. which local
    // `to` exist).
    state.contacts.throttle(signer, now)?;
    match state.contacts.federated(signer, &event, now).await? {
        Some((row, created)) => {
            let status = if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            let contact = state.contacts.view_of(&row, &event.to)?;
            Ok((status, Json(contact)).into_response())
        }
        None => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}
