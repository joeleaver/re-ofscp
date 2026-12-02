//! HTTP endpoints for Web Push (spec §10.3).
//!
//! | Route | Auth | Answers |
//! | --- | --- | --- |
//! | `GET /api/push/public-key` | none needed | `200` |
//! | `POST /api/push/subscribe` | signed, local actor | `201`, `400`, `403`, `409`, `429`, `503` |
//! | `POST /api/push/unsubscribe` | signed, local actor | `204`, `400` |
//!
//! Remote signers are refused with `403` before anything else (security
//! requirement 1). Without `VAPID_PRIVATE_KEY` none of these routes exists
//! (`404`; docs/decisions/0024).

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ofscp_core::LocalId;
use ofscp_core::wire::{PushPublicKey, PushSubscribeResponse};

use super::request::{self, Invalid};
use super::store::class;
use super::{Push, SubscribeError};
use crate::AppState;
use crate::problem::Problem;
use crate::signing::Authenticated;

/// Largest body: an endpoint, two keys and room for extension fields.
pub const BODY_LIMIT: usize = 8 * 1024;
/// `Retry-After` while the federation policy is not loaded.
const POLICY_RETRY_SECS: u64 = 5;

/// The push routes: none when Web Push is off.
pub fn router(push: Option<&std::sync::Arc<Push>>) -> Router<AppState> {
    if push.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/api/push/public-key", get(public_key))
        .route("/api/push/subscribe", post(subscribe))
        .route("/api/push/unsubscribe", post(unsubscribe))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

impl From<Invalid> for Problem {
    fn from(e: Invalid) -> Self {
        Problem::bad_request().with_detail(e.to_string())
    }
}

impl From<SubscribeError> for Problem {
    fn from(e: SubscribeError) -> Self {
        let detail = e.to_string();
        match e {
            SubscribeError::Denied => Problem::federation_denied().with_detail(detail),
            SubscribeError::PolicyUnknown => {
                Problem::service_unavailable(POLICY_RETRY_SECS).with_detail(detail)
            }
            SubscribeError::Refused => Problem::bad_request().with_detail(detail),
            SubscribeError::Taken => Problem::conflict().with_detail(detail),
            SubscribeError::Limited(l) => Problem::too_many_requests(l.retry_after),
            SubscribeError::Db(e) => {
                tracing::error!(error = class(&e), "push subscription operation failed");
                Problem::internal()
            }
        }
    }
}

/// The push service; the routes exist only with one.
fn push(state: &AppState) -> Result<&Push, Problem> {
    state.push.as_deref().ok_or_else(Problem::not_found)
}

/// `GET /api/push/public-key`.
pub async fn public_key(State(state): State<AppState>) -> Result<Json<PushPublicKey>, Problem> {
    Ok(Json(PushPublicKey {
        public_key: push(&state)?.public_key().to_owned(),
    }))
}

/// `POST /api/push/subscribe`.
pub async fn subscribe(
    State(state): State<AppState>,
    auth: Authenticated,
    body: Bytes,
) -> Result<(StatusCode, Json<PushSubscribeResponse>), Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let (endpoint, keys) = request::subscribe_body(&body)?;
    let id = push(&state)?
        .subscribe(actor, &auth.0.key_id, &endpoint, &keys)
        .await?;
    let id = LocalId::new(&id).map_err(|_| {
        tracing::error!("a push subscription's id is not a local id");
        Problem::internal()
    })?;
    Ok((StatusCode::CREATED, Json(PushSubscribeResponse { id })))
}

/// `POST /api/push/unsubscribe`.
pub async fn unsubscribe(
    State(state): State<AppState>,
    auth: Authenticated,
    body: Bytes,
) -> Result<StatusCode, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let endpoint = request::unsubscribe_body(&body)?;
    push(&state)?.unsubscribe(actor, &endpoint).await?;
    Ok(StatusCode::NO_CONTENT)
}
