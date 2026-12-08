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
//!    a use of the invite, all in a task of its own
//!    ([`crate::groups::Groups::provision_guest`]). A join known to have
//!    left no membership takes the account and its key back, so a refusal
//!    leaves nothing behind.
//!
//! The answer is `201` with the actor, the key id, the guest's profile, the
//! group and the role (`guest`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::wire::{GuestCreateRequest, GuestCreateResponse};

use crate::AppState;
use crate::accounts::Charge;
use crate::accounts::MAX_DISPLAY_NAME_CHARS;
use crate::accounts::routes::{check_device_key, internal, limited};
use crate::client::{Peer, client_keys_by};
use crate::groups::guests::NewGuest;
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
    // Charged like an invite-mode registration (decision 0004): the per-client
    // and per-/48 request budgets. No creation budget: a guest needs an invite.
    let client = client_keys_by(state.config.client_ip_header.as_deref(), &headers, &peer);
    accounts
        .limits
        .charge(&client, Charge::Auth, now)
        .map_err(limited)?;
    let Object(req) = serde_json::from_slice::<Object<GuestCreateRequest>>(&body)
        .map_err(|e| Problem::bad_request().with_detail(format!("invalid request body: {e}")))?;
    let device_name = check_device_key(&req.public_key, req.algorithm.as_ref(), &req.device_name)?;
    let display_name = guest_name(req.display_name.as_deref())?;

    let invite = state.groups.guest_invite(&token).await?;
    let new = NewGuest {
        display_name: display_name.to_owned(),
        public_key: req.public_key.clone(),
        device_name: device_name.to_owned(),
        expires_at: now.saturating_add(state.config.guest_lifetime_secs),
    };
    let guest = state.groups.provision_guest(&invite, new).await?;
    // The guest exists and has joined: a profile read failing now answers
    // `500` and leaves it so, to expire unused if the client retries.
    let profile = state
        .profiles
        .profile_of(guest.actor.handle())
        .await
        .map_err(internal)?
        .ok_or_else(|| internal("a provisioned guest has no profile"))?;
    let created = GuestCreateResponse {
        actor: guest.actor,
        key_id: guest.key_id,
        profile,
        group_id: guest.joined.group_id,
        role: guest.joined.role,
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
