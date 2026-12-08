//! `POST /api/invites/{token}/guest` (§5.6): provisioning a guest account
//! from an invite (§4.8; docs/decisions/0031).
//!
//! The request is unsigned and carries the guest's first device key. In
//! order:
//!
//! 1. The source's rate limit (the one the other unauthenticated account
//!    endpoints share): `429`.
//! 2. The body: a JSON object, an Ed25519 key, a device name within bounds
//!    and a `displayName` without control characters (§5.1.1): `400`.
//! 3. The invite, as for a redemption: `404` for an unknown, revoked or
//!    expired token or a group gone, `409` when a limited invite has no use
//!    left.
//! 4. Whether the invite provisions guests: `403` when its `grantsGuest` is
//!    false, or its creator no longer manages the group.
//! 5. The account, with a fresh `guest_…` handle and an `expiresAt` one
//!    guest lifetime ahead, then its key, then its join as `guest`, taking
//!    a use of the invite. A join that fails takes the account and its key
//!    back, so no guest is left bound to a group it never joined.
//!
//! The answer is `201` with the actor, the key id, the guest's profile, the
//! group and the role (`guest`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::Actor;
use re_ofscp_types::auth::ED25519;
use re_ofscp_types::wire::{GuestCreateRequest, GuestCreateResponse};

use crate::AppState;
use crate::accounts::routes::{check_device_key, internal, limited};
use crate::accounts::{MAX_DISPLAY_NAME_CHARS, User};
use crate::client::{Peer, client_key};
use crate::object_body::Object;
use crate::person_name::{self, NameError};
use crate::problem::Problem;

/// A guest's display name when the request names none.
pub const DEFAULT_GUEST_NAME: &str = "Guest";

/// `POST /api/invites/{token}/guest` (§5.6).
pub async fn provision(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(token): Path<String>,
    body: Bytes,
) -> Result<Response, Problem> {
    let now = state.verifier.now();
    let accounts = &state.accounts;
    accounts
        .per_source
        .check(&client_key(&state.config, &headers, &peer), now)
        .map_err(limited)?;
    let Object(req) = serde_json::from_slice::<Object<GuestCreateRequest>>(&body)
        .map_err(|e| Problem::bad_request().with_detail(format!("invalid request body: {e}")))?;
    let device_name = check_device_key(&req.public_key, req.algorithm.as_ref(), &req.device_name)?;
    let display_name = guest_name(req.display_name.as_deref())?;

    let invite = state.groups.guest_invite(&token).await?;
    let expires_at = now.saturating_add(state.config.guest_lifetime_secs);
    let user = accounts
        .store
        .create_guest(display_name, invite.group_id(), expires_at, now)
        .await
        .map_err(internal)?;
    let joined = async {
        let key = accounts
            .store
            .add_device_key(&user, &req.public_key, ED25519, device_name, now)
            .await
            .map_err(internal)?;
        let actor = Actor::new(&user.handle, accounts.domain.clone()).map_err(internal)?;
        let response = state.groups.join_new_guest(&invite, &actor).await?;
        Ok::<_, Problem>((actor, key.key_id, response))
    }
    .await;
    let (actor, key_id, response) = match joined {
        Ok(done) => done,
        Err(problem) => {
            take_back(&state, &user).await;
            return Err(problem);
        }
    };
    let profile = state
        .profiles
        .profile_of(&user.handle)
        .await
        .map_err(internal)?
        .ok_or_else(|| internal("a provisioned guest has no profile"))?;
    let created = GuestCreateResponse {
        actor,
        key_id,
        profile,
        group_id: response.group_id,
        role: response.role,
    };
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// The guest's display name: `displayName` trimmed, or
/// [`DEFAULT_GUEST_NAME`] when absent or blank; `400` when too long or
/// holding a control character (§5.1.1).
fn guest_name(raw: Option<&str>) -> Result<&str, Problem> {
    let Some(raw) = raw.filter(|r| !person_name::trim(r).is_empty()) else {
        return Ok(DEFAULT_GUEST_NAME);
    };
    person_name::display_name(raw, MAX_DISPLAY_NAME_CHARS).map_err(|e| {
        Problem::bad_request().with_detail(match e {
            NameError::Length => {
                format!("displayName is limited to {MAX_DISPLAY_NAME_CHARS} characters")
            }
            NameError::ControlChar => "displayName must not contain control characters".to_owned(),
        })
    })
}

/// Undo a provisioning whose join failed: delete the guest and its key. A
/// failure here leaves an account bound to a group it never joined, which
/// expires with its lifetime and is then revoked by the sweeper.
async fn take_back(state: &AppState, user: &User) {
    if let Err(e) = state.accounts.store.delete_unjoined_guest(user).await {
        tracing::warn!(error = %e, handle = %user.handle, "taking back an unjoined guest failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_name_defaults_and_is_checked() {
        assert_eq!(guest_name(None).unwrap(), DEFAULT_GUEST_NAME);
        assert_eq!(guest_name(Some("  ")).unwrap(), DEFAULT_GUEST_NAME);
        assert_eq!(guest_name(Some(" Ada ")).unwrap(), "Ada");
        assert!(guest_name(Some("A\u{7}da")).is_err());
        assert!(guest_name(Some(&"x".repeat(MAX_DISPLAY_NAME_CHARS + 1))).is_err());
    }
}
