//! HTTP endpoints for account recovery (§4.1.3, lost-conn/ofscp#71).
//!
//! | Route | Auth | Answers |
//! | --- | --- | --- |
//! | `POST /api/auth/recover` | none | `202 {}`; `400`, `429`, `503` |
//! | `POST /api/auth/recover/confirm` | recovery token | `204`; `400`, `429`, `503` |

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::auth::{RecoveryConfirmRequest, RecoveryRequest};
use re_ofscp_types::is_valid_handle;

use crate::AppState;
use crate::accounts::Charge;
use crate::accounts::routes::{charge_client, client_of};
use crate::client::Peer;
use crate::problem::Problem;
use crate::secret_body::SecretBody;

/// `POST /api/auth/recover`: ask for a recovery token by mail. In #71's
/// order: a missing or invalid handle (an actor such as `alice@x`
/// included, never rewritten) is `400`; then the client's budgets (`429`,
/// whatever the handle); then `503` if mail cannot be delivered; otherwise
/// `202 {}`, the same for every handle, mail or none.
pub async fn recover(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<RecoveryRequest>,
) -> Result<Response, Problem> {
    if !is_valid_handle(&req.handle) {
        return Err(Problem::bad_request().with_detail("handle is not a valid handle (§2.2.1)"));
    }
    let now = state.verifier.now();
    let client = client_of(&state, &headers, &peer);
    charge_client(&state, &client, Charge::Auth, now)?;
    charge_client(&state, &client, Charge::Recovery, now)?;
    state.recovery.request(&req.handle)?;
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!({}))).into_response())
}

/// `POST /api/auth/recover/confirm`: redeem a recovery token with a new
/// password. `204` with no bootstrap token: the client signs in with the
/// new password.
pub async fn confirm(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<RecoveryConfirmRequest>,
) -> Result<StatusCode, Problem> {
    let now = state.verifier.now();
    charge_client(
        &state,
        &client_of(&state, &headers, &peer),
        Charge::Auth,
        now,
    )?;
    state
        .recovery
        .confirm(&state.accounts, &req.token, &req.new_password, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
