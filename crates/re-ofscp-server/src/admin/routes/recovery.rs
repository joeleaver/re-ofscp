//! Admin-issued password resets (docs/decisions/0033): the fallback for a
//! provider without mail, or a user without a recovery address.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::admin::{AdminRole, PasswordResetIssued};

use super::{SERVER_ERROR, internal};
use crate::AppState;
use crate::accounts::recovery::AdminIssueError;
use crate::admin::auth::AdminCtx;
use crate::problem::Problem;
use crate::timefmt::rfc3339;

/// `POST /api/admin/accounts/{handle}/password-reset` (operator): issue a
/// one-time reset token for the account, superseding any earlier one.
/// `201` with the token (and `Cache-Control: no-store`), shown only here
/// and never logged; the admin hands it to the user, who spends it at
/// `POST /api/auth/recover/confirm`.
/// `404` unknown account, `409` a guest or disabled account.
pub async fn issue_password_reset(
    State(state): State<AppState>,
    ctx: AdminCtx,
    Path(handle): Path<String>,
) -> Result<Response, Problem> {
    const ACTION: &str = "account.password_reset";
    ctx.require(&state, AdminRole::Operator, ACTION, &handle)
        .await?;
    let entry = ctx.begin(&state, ACTION, &handle, "").await?;
    match state
        .recovery
        .issue_for_admin(&handle, &ctx.admin.username, ctx.now)
        .await
    {
        Ok(issued) => {
            // The expiry, never the token, goes in the log.
            entry
                .ok(&format!("expires {}", rfc3339(issued.expires_at)))
                .await;
            let body = PasswordResetIssued {
                handle,
                token: issued.token,
                expires_at: rfc3339(issued.expires_at),
            };
            // The body carries a secret: no cache may keep it.
            Ok((
                StatusCode::CREATED,
                [(header::CACHE_CONTROL, "no-store")],
                Json(body),
            )
                .into_response())
        }
        Err(AdminIssueError::NotFound) => {
            entry.failed("no such account").await;
            Err(Problem::not_found().with_detail("no such account"))
        }
        Err(e @ (AdminIssueError::Guest | AdminIssueError::Disabled)) => {
            entry.failed(&e.to_string()).await;
            Err(Problem::conflict().with_detail(e.to_string()))
        }
        Err(AdminIssueError::Store(e)) => {
            entry.failed(SERVER_ERROR).await;
            Err(internal(e))
        }
    }
}
