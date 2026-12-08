//! The recovery endpoints (spec §4.1.3; the statuses and check order are
//! lost-conn/ofscp#71's, docs/decisions/0033).
//!
//! | Route | Answers |
//! | --- | --- |
//! | `POST /api/auth/recover` | `202 {}` for every valid handle; `400` invalid handle; `429` per client; `503` no transport or queue full |
//! | `POST /api/auth/recover/confirm` | `204`; `400 bad_request` bad password (token kept); `400 recovery_token_invalid`; `429` per client |

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::auth::{RecoverConfirmRequest, RecoverRequest};
use re_ofscp_types::is_valid_handle;

use super::{ConfirmError, RETRY_SECS, RequestError};
use crate::AppState;
use crate::accounts::PasswordError;
use crate::accounts::limits::Charge;
use crate::accounts::routes::{busy, charge_client, client_of, internal};
use crate::client::Peer;
use crate::problem::Problem;
use crate::secret_body::SecretBody;

/// `POST /api/auth/recover` (§4.1.3): `202 {}` for every valid handle,
/// whether or not anything is mailed.
///
/// Every check here depends on the request and its client alone, never on
/// the account: the transport, the handle's syntax, the client's budgets
/// and the queue. The account is looked at only by the queued work.
pub async fn recover(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<RecoverRequest>,
) -> Result<Response, Problem> {
    if !state.recovery.enabled() {
        return Err(unavailable(RequestError::Unconfigured));
    }
    if !is_valid_handle(&req.handle) {
        return Err(Problem::bad_request().with_detail("not a valid handle"));
    }
    let now = state.verifier.now();
    let client = client_of(&state, &headers, &peer);
    charge_client(&state, &client, Charge::Auth, now)?;
    charge_client(&state, &client, Charge::Recovery, now)?;
    state.recovery.request(req.handle).map_err(unavailable)?;
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({}))).into_response())
}

/// The interim `503`: no transport configured, or too much in hand. Both
/// are the same for every handle.
fn unavailable(e: RequestError) -> Problem {
    Problem::service_unavailable(RETRY_SECS).with_detail(e.to_string())
}

/// `POST /api/auth/recover/confirm` (§4.1.3): `204` once the password is
/// set and every device key revoked.
pub async fn confirm(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<RecoverConfirmRequest>,
) -> Result<StatusCode, Problem> {
    let now = state.verifier.now();
    charge_client(
        &state,
        &client_of(&state, &headers, &peer),
        Charge::Auth,
        now,
    )?;
    match state
        .recovery
        .confirm(&req.token, &req.new_password, now)
        .await
    {
        Ok(handle) => {
            tracing::info!(handle = %handle, "password reset by recovery token");
            Ok(StatusCode::NO_CONTENT)
        }
        Err(ConfirmError::Password(PasswordError::Busy)) => Err(busy()),
        Err(ConfirmError::Password(PasswordError::Internal(e))) => Err(internal(e)),
        Err(ConfirmError::Password(e)) => Err(Problem::bad_request().with_detail(e.to_string())),
        Err(ConfirmError::Invalid) => Err(Problem::recovery_token_invalid()
            .with_detail("the recovery token is unknown, expired, used or superseded")),
        Err(ConfirmError::Store(e)) => Err(internal(e)),
    }
}
