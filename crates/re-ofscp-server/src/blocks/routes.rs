//! HTTP endpoints for blocks (§6.8) and DM settings (§6.9;
//! docs/decisions/0030).
//!
//! | Route | Auth | Answers |
//! | --- | --- | --- |
//! | `GET /api/me/blocks` | signed, local actor | `200` |
//! | `PUT /api/me/blocks/{userRef}` | signed, local actor | `201`, `200` (already blocked), `400`, `404`, `409` |
//! | `DELETE /api/me/blocks/{userRef}` | signed, local actor | `204`, `400` |
//! | `GET /api/me/dm-settings` | signed, local actor | `200` |
//! | `PUT /api/me/dm-settings` | signed, local actor | `200`, `400` |
//!
//! The DM-settings routes are mounted only while
//! [`crate::discovery::DM_CONSENT`] is on; until then they are the
//! router's ordinary `404`, as §6.9 has a provider that does not advertise
//! `dmConsent` answer them.
//!
//! Remote signers are refused with `403` before anything else (security
//! requirement 1). The block routes define no body; one sent is ignored.
//! Bodies are ofscp-core's wire types (`block.json`,
//! `blocks-response.json`, `dm-settings.json`), each with `metadata`.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use ofscp_core::wire::{Block, BlocksResponse, DmSettings};
use re_ofscp_types::Actor;

use super::{BlockError, prefs};
use crate::AppState;
use crate::problem::Problem;
use crate::profiles::user_ref;
use crate::signing::Authenticated;

/// Largest `PUT /api/me/dm-settings` body: two short strings, with room
/// for extension fields.
pub const BODY_LIMIT: usize = 4 * 1024;

/// The block routes, and the DM-settings routes while
/// [`crate::discovery::DM_CONSENT`] is on.
pub fn router() -> axum::Router<AppState> {
    let blocks = axum::Router::new()
        .route("/api/me/blocks", get(list))
        .route("/api/me/blocks/{user_ref}", put(block).delete(unblock));
    if !crate::discovery::DM_CONSENT {
        return blocks;
    }
    blocks.route(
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
            BlockError::Db(_) => {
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

/// Whether `actor`, a local actor, is an active user here (§6.1
/// *Subject*: a disabled or deleted account is not hosted).
async fn hosted(state: &AppState, actor: &Actor) -> Result<bool, Problem> {
    let profile = state.profiles.store.profile(actor.handle()).await;
    Ok(profile.map_err(internal)?.is_some())
}

fn internal(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "blocks or dm settings operation failed");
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

/// `PUT /api/me/blocks/{userRef}`, in §6.8's order of checks:
/// authentication; a malformed `{userRef}`, or the caller, `400`; a local
/// `{userRef}` naming no active user here, `404` (a remote actor is not
/// looked up); then the block (`200` existing, `409` past the limit,
/// `201` new).
pub async fn block(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<(StatusCode, Json<Block>), Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let actor = path_user(&raw, &state)?;
    if actor == *owner {
        return Err(BlockError::SelfBlock.into());
    }
    if actor.is_local_to(&state.config.domain) && !hosted(&state, &actor).await? {
        return Err(Problem::not_found().with_detail("no such user on this provider"));
    }
    let now = state.verifier.now();
    let (block, created) = state.blocks.block(owner, &actor, now).await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(block)))
}

/// `DELETE /api/me/blocks/{userRef}`: never refused for an unknown or
/// disabled actor (§6.8).
pub async fn unblock(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(raw): Path<String>,
) -> Result<StatusCode, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let actor = path_user(&raw, &state)?;
    state
        .blocks
        .unblock(owner, &actor, state.verifier.now())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/me/dm-settings`.
pub async fn dm_settings(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<DmSettings>, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let prefs = state.dm_settings.get(owner).await.map_err(internal)?;
    Ok(Json(prefs.to_wire()))
}

/// `PUT /api/me/dm-settings`: replaces both settings; `200` with them.
pub async fn put_dm_settings(
    State(state): State<AppState>,
    auth: Authenticated,
    body: Bytes,
) -> Result<Json<DmSettings>, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let prefs = prefs::put_body(&body).map_err(|e| Problem::bad_request().with_detail(e))?;
    let now = state.verifier.now();
    state
        .dm_settings
        .put(owner, prefs, now)
        .await
        .map_err(internal)?;
    Ok(Json(prefs.to_wire()))
}
