//! HTTP endpoints for blocks and DM preferences (docs/decisions/0030).
//!
//! | Route | Auth | Answers |
//! | --- | --- | --- |
//! | `GET /api/me/blocks` | signed, local actor | `200` |
//! | `PUT /api/me/blocks/{userRef}` | signed, local actor | `201`, `200` (already blocked), `400`, `409` |
//! | `DELETE /api/me/blocks/{userRef}` | signed, local actor | `204`, `400` |
//! | `GET /api/me/dm-settings` | signed, local actor | `200` |
//! | `PUT /api/me/dm-settings` | signed, local actor | `200`, `400` |
//!
//! Remote signers are refused with `403` before anything else (security
//! requirement 1). The block routes define no body; one sent is ignored.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use re_ofscp_types::Actor;

use super::{Block, BlockError, BlocksResponse, prefs};
use crate::AppState;
use crate::privacy::DmPreferences;
use crate::problem::Problem;
use crate::profiles::user_ref;
use crate::signing::Authenticated;

/// Largest `PUT /api/me/dm-settings` body: two short strings, with room
/// for extension fields.
pub const BODY_LIMIT: usize = 4 * 1024;

/// The block and DM-preference routes.
pub fn router() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/api/me/blocks", get(list))
        .route("/api/me/blocks/{user_ref}", put(block).delete(unblock))
        .route(
            "/api/me/dm-settings",
            get(dm_settings)
                .put(put_dm_settings)
                .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT)),
        )
}

impl From<BlockError> for Problem {
    fn from(e: BlockError) -> Self {
        let detail = e.to_string();
        let p = match e {
            BlockError::SelfBlock => Problem::bad_request(),
            BlockError::Limit | BlockError::Contended => Problem::conflict(),
            BlockError::TooMany(_) | BlockError::Db(_) => {
                tracing::error!(error = %detail, "block operation failed");
                return Problem::internal();
            }
        };
        p.with_detail(detail)
    }
}

/// The user a `{userRef}` segment names (§2.2), or `400`.
fn path_user(raw: &str, state: &AppState) -> Result<Actor, Problem> {
    user_ref::resolve_actor(raw, &state.config.domain).ok_or_else(|| {
        Problem::bad_request()
            .with_detail("`userRef` must be a handle, an actor or a user object URI")
    })
}

fn internal(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "dm preferences operation failed");
    Problem::internal()
}

/// `GET /api/me/blocks`.
pub async fn list(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<BlocksResponse>, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let blocks = state.blocks.list(owner).await?;
    Ok(Json(BlocksResponse {
        blocks,
        metadata: Vec::new(),
    }))
}

/// `PUT /api/me/blocks/{userRef}`.
pub async fn block(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<(StatusCode, Json<Block>), Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let actor = path_user(&raw, &state)?;
    let now = state.verifier.now();
    let (block, created) = state.blocks.block(owner, &actor, now).await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(block)))
}

/// `DELETE /api/me/blocks/{userRef}`.
pub async fn unblock(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<StatusCode, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let actor = path_user(&raw, &state)?;
    state.blocks.unblock(owner, &actor).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/me/dm-settings`.
pub async fn dm_settings(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<DmPreferences>, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    Ok(Json(state.dm_settings.get(owner).await.map_err(internal)?))
}

/// `PUT /api/me/dm-settings`: replaces both settings; `200` with them.
pub async fn put_dm_settings(
    State(state): State<AppState>,
    auth: Authenticated,
    body: Bytes,
) -> Result<Json<DmPreferences>, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let prefs = prefs::put_body(&body).map_err(|e| Problem::bad_request().with_detail(e))?;
    let now = state.verifier.now();
    state
        .dm_settings
        .put(owner, prefs, now)
        .await
        .map_err(internal)?;
    Ok(Json(prefs))
}
