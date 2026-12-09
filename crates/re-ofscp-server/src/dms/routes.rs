//! HTTP endpoints for direct messages (spec §7.4, §8.3, §6.9;
//! docs/decisions/0036).
//!
//! | Route | Auth | Answers |
//! | --- | --- | --- |
//! | `POST /api/federation/dms/{dmId}/messages` | user-signed, local or remote | `201`, `200`, `400`, `403`, `429` |
//! | `GET /api/me/dms` | signed, local actor | `200`, `400` |
//! | `PUT /api/me/dms/{dmId}` | signed, local actor | `200`, `400`, `403`, `429`, `503` |
//! | `POST /api/me/dms/{dmId}/accept` | signed, local actor | `200`, `404`, `429` |
//! | `POST /api/me/dms/{dmId}/decline` | signed, local actor | `200`, `404`, `429` |
//! | `GET /api/dms/{dmId}/messages` | signed, participant | `200`, `400`, `404` |
//! | `GET /api/dms/{dmId}/messages/{messageId}` | signed, participant | `200`, `404` |
//! | `GET /api/dms/{dmId}/messages/{messageId}/replies` | signed, participant | `200`, `400`, `404` |
//! | `GET /api/dms/{dmId}/messages/{messageId}/reactions` | signed, participant | `200`, `400`, `404` |
//!
//! Every route is signed: an unsigned request is `401` (§4.5, none of them
//! takes anonymous readers). On the `/api/me` routes a remote signer is
//! `403` before anything else (security requirement 1). A remote signer
//! whose provider the federation policy denies never gets here: the
//! signature layer answers `403` `federation_denied` first (§8
//! *Authorization*). Accept and decline define no body; one sent is
//! ignored.

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ofscp_core::wire::{DmConversation, Message, MessagesPage, Paged, Reaction};
use serde_json::Value;

use super::DmError;
use super::store::Consent;
use crate::AppState;
use crate::groups::paging::PageQuery;
use crate::json_text::Bounded;
use crate::messages::Created;
use crate::messages::routes::MESSAGE_BODY_LIMIT;
use crate::problem::Problem;
use crate::query::QueryParams;
use crate::signing::Authenticated;

/// `Retry-After` while the federation policy is not loaded.
const POLICY_RETRY_SECS: u64 = 5;

/// The DM routes.
pub fn router() -> Router<AppState> {
    let limit = || DefaultBodyLimit::max(MESSAGE_BODY_LIMIT);
    Router::new()
        .route(
            "/api/federation/dms/{dm_id}/messages",
            post(send).layer(limit()),
        )
        .route("/api/me/dms", get(list))
        .route("/api/me/dms/{dm_id}", put(pointer).layer(limit()))
        .route("/api/me/dms/{dm_id}/accept", post(accept))
        .route("/api/me/dms/{dm_id}/decline", post(decline))
        .route("/api/dms/{dm_id}/messages", get(history))
        .route("/api/dms/{dm_id}/messages/{message_id}", get(message))
        .route(
            "/api/dms/{dm_id}/messages/{message_id}/replies",
            get(replies),
        )
        .route(
            "/api/dms/{dm_id}/messages/{message_id}/reactions",
            get(reactions),
        )
}

impl From<DmError> for Problem {
    fn from(e: DmError) -> Self {
        match e {
            DmError::Invalid(detail) => Problem::bad_request().with_detail(detail),
            DmError::NotFound(detail) => Problem::not_found().with_detail(detail),
            DmError::Denied(domain) => Problem::federation_denied()
                .with_detail(format!("federation with {domain} is not permitted")),
            DmError::PolicyUnknown => Problem::service_unavailable(POLICY_RETRY_SECS),
            // Identical whichever rule refused it (§6.8, §6.9).
            DmError::Refused => Problem::dm_refused(),
            DmError::RequestPending => Problem::dm_request_pending(),
            DmError::Forbidden(detail) => Problem::forbidden().with_detail(detail),
            DmError::RateLimited(l) => Problem::too_many_requests(l.retry_after),
            DmError::Message(e) => Problem::from(e),
            DmError::Db(e) => Problem::from(crate::messages::MessageError::from(e)),
            DmError::Rel(e) => {
                tracing::error!(error = %e, "a DM's relationship lookup failed");
                Problem::internal()
            }
        }
    }
}

/// `POST /api/federation/dms/{dmId}/messages` (§7.4 *Sending*, §8.3):
/// `201` with the stored message, `200` with an earlier one of the same
/// `clientMessageId`.
async fn send(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(dm_id): Path<String>,
    Json(Bounded(body)): Json<Bounded<Value>>,
) -> Result<Response, Problem> {
    let author = auth.actor();
    state.dms.throttle(author)?;
    Ok(match state.dms.send(author, &dm_id, body).await? {
        Created::New(m) => (StatusCode::CREATED, Json(m.to_wire())).into_response(),
        Created::Existing(m) => (StatusCode::OK, Json(m.to_wire())).into_response(),
    })
}

/// `GET /api/me/dms` (§7.4 *Listing & reading*).
async fn list(
    State(state): State<AppState>,
    auth: Authenticated,
    q: QueryParams,
) -> Result<Json<Paged<DmConversation>>, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let query = PageQuery::from_query(&q).map_err(|e| Problem::bad_request().with_detail(e.0))?;
    Ok(Json(state.dms.list(owner, &query).await?))
}

/// `PUT /api/me/dms/{dmId}` (§7.4 *Conversation pointers*).
async fn pointer(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(dm_id): Path<String>,
    Json(Bounded(body)): Json<Bounded<Value>>,
) -> Result<Json<DmConversation>, Problem> {
    let caller = auth.local_actor(&state.config.domain)?;
    state.dms.throttle(caller)?;
    Ok(Json(state.dms.put_pointer(caller, &dm_id, body).await?))
}

/// `POST /api/me/dms/{dmId}/accept` (§6.9).
async fn accept(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(dm_id): Path<String>,
) -> Result<Json<DmConversation>, Problem> {
    let caller = auth.local_actor(&state.config.domain)?;
    state.dms.throttle(caller)?;
    Ok(Json(
        state
            .dms
            .set_consent(caller, &dm_id, Consent::Accepted)
            .await?,
    ))
}

/// `POST /api/me/dms/{dmId}/decline` (§6.9).
async fn decline(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(dm_id): Path<String>,
) -> Result<Json<DmConversation>, Problem> {
    let caller = auth.local_actor(&state.config.domain)?;
    state.dms.throttle(caller)?;
    Ok(Json(
        state
            .dms
            .set_consent(caller, &dm_id, Consent::Declined)
            .await?,
    ))
}

/// `GET /api/dms/{dmId}/messages` (§7.4 *Listing & reading*).
async fn history(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(dm_id): Path<String>,
    q: QueryParams,
) -> Result<Json<MessagesPage>, Problem> {
    Ok(Json(state.dms.history(auth.actor(), &dm_id, &q).await?))
}

/// `GET /api/dms/{dmId}/messages/{messageId}`.
async fn message(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((dm_id, message_id)): Path<(String, String)>,
) -> Result<Json<Message>, Problem> {
    Ok(Json(
        state.dms.message(auth.actor(), &dm_id, &message_id).await?,
    ))
}

/// `GET /api/dms/{dmId}/messages/{messageId}/replies?provider=…` (§7.4
/// *Replies*).
async fn replies(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((dm_id, message_id)): Path<(String, String)>,
    q: QueryParams,
) -> Result<Json<MessagesPage>, Problem> {
    Ok(Json(
        state
            .dms
            .replies(auth.actor(), &dm_id, &message_id, &q)
            .await?,
    ))
}

/// `GET /api/dms/{dmId}/messages/{messageId}/reactions`.
async fn reactions(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((dm_id, message_id)): Path<(String, String)>,
    q: QueryParams,
) -> Result<Json<Paged<Reaction>>, Problem> {
    Ok(Json(
        state
            .dms
            .reactions(auth.actor(), &dm_id, &message_id, &q)
            .await?,
    ))
}
