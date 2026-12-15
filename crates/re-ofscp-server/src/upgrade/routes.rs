//! `POST /api/me/claim` and `POST /api/me/merge` (§4.8.1). Both are signed
//! by the guest's device key and are local-account endpoints. On success
//! both answer `200` with the new actor, the unchanged key id and the new
//! profile.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use re_ofscp_types::Actor;
use re_ofscp_types::wire::{GuestClaimRequest, GuestMergeRequest, GuestUpgradeResponse};

use super::{UpgradeError, claim, merge};
use crate::AppState;
use crate::accounts::password::BUSY_RETRY_SECS;
use crate::accounts::routes::internal;
use crate::client::{Peer, client_keys_by};
use crate::problem::Problem;
use crate::secret_body::SecretBody;
use crate::signing::Authenticated;

/// The `Retry-After` of an upgrade that waits for another guest's
/// re-keying (docs/decisions/0040, *Re-keying is serialized*).
const CONTENDED_RETRY_SECS: u64 = 1;

/// Largest body either endpoint accepts.
pub const BODY_LIMIT: usize = 16 * 1024;

/// `POST /api/me/claim`.
pub async fn claim(
    State(state): State<AppState>,
    auth: Authenticated,
    SecretBody(req): SecretBody<GuestClaimRequest>,
) -> Result<Json<GuestUpgradeResponse>, Problem> {
    let guest = auth.local_actor(&state.config.domain)?;
    let handle = claim::claim(&state, guest, &req).await.map_err(problem)?;
    respond(&state, &auth, &handle).await
}

/// `POST /api/me/merge`.
pub async fn merge(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    auth: Authenticated,
    SecretBody(req): SecretBody<GuestMergeRequest>,
) -> Result<Json<GuestUpgradeResponse>, Problem> {
    let guest = auth.local_actor(&state.config.domain)?;
    let source = client_keys_by(state.config.client_ip_header.as_deref(), &headers, &peer);
    let handle = merge::merge(&state, guest, &source, &req)
        .await
        .map_err(problem)?;
    respond(&state, &auth, &handle).await
}

async fn respond(
    state: &AppState,
    auth: &Authenticated,
    handle: &str,
) -> Result<Json<GuestUpgradeResponse>, Problem> {
    let actor = Actor::new(handle, state.config.domain.clone()).map_err(internal)?;
    let profile = state
        .profiles
        .profile_of(handle)
        .await
        .map_err(internal)?
        .ok_or_else(|| internal(format!("the upgraded account {handle} has no profile")))?;
    Ok(Json(GuestUpgradeResponse {
        actor,
        key_id: auth.0.key_id.clone(),
        profile,
    }))
}

fn problem(e: UpgradeError) -> Problem {
    match e {
        UpgradeError::Closed => Problem::registration_closed(),
        UpgradeError::InviteRequired => Problem::invite_required(),
        UpgradeError::Invalid(detail) => Problem::bad_request().with_detail(detail),
        UpgradeError::NotGuest
        | UpgradeError::SameAccount
        | UpgradeError::HandleTaken
        | UpgradeError::InProgress => Problem::conflict().with_detail(e.to_string()),
        UpgradeError::Revoked => Problem::forbidden().with_detail(e.to_string()),
        UpgradeError::Unauthorized => Problem::unauthorized().with_detail(e.to_string()),
        UpgradeError::Limited(secs) => Problem::too_many_requests(secs),
        UpgradeError::Busy => Problem::service_unavailable(BUSY_RETRY_SECS)
            .with_detail("too many sign-ins in progress; retry shortly"),
        UpgradeError::Contended => {
            Problem::service_unavailable(CONTENDED_RETRY_SECS).with_detail(e.to_string())
        }
        UpgradeError::Internal(e) => internal(e),
    }
}
