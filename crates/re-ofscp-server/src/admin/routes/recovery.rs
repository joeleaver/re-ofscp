//! Admin-issued recovery tokens (§4.1.3, lost-conn/ofscp#71;
//! docs/decisions/0033): the fallback for an account with no recovery
//! address, or a provider with no mail.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use re_ofscp_types::admin::{AdminRole, RecoveryTokenCreated};

use super::{SERVER_ERROR, internal};
use crate::AppState;
use crate::admin::auth::AdminCtx;
use crate::problem::Problem;
use crate::recovery::AdminIssueError;
use crate::timefmt::rfc3339;

/// `POST /api/admin/accounts/{handle}/recovery-token` (operator): issue a
/// recovery token for an active full account, superseding its earlier
/// unused ones. `201` with the token and link, shown only here; the audit
/// log records the token's hash, never the token. The admin hands it to
/// the account's owner, who redeems it with a new password.
pub async fn issue_token(
    State(state): State<AppState>,
    ctx: AdminCtx,
    Path(handle): Path<String>,
) -> Result<Response, Problem> {
    ctx.require(
        &state,
        AdminRole::Operator,
        "account.recovery_token",
        &handle,
    )
    .await?;
    let entry = ctx
        .begin(&state, "account.recovery_token", &handle, "")
        .await?;
    let result = state
        .recovery
        .issue_by_admin(&state.accounts, &handle, &ctx.admin.username, ctx.now)
        .await;
    match result {
        Ok(issued) => {
            entry.ok(&format!("id {}", issued.token_hash)).await;
            let link = format!(
                "https://{}/recover?token={}",
                state.config.domain, issued.token
            );
            let created = RecoveryTokenCreated {
                handle,
                token: issued.token,
                link,
                expires_at: rfc3339(issued.expires_at),
            };
            Ok((StatusCode::CREATED, Json(created)).into_response())
        }
        Err(e) => {
            let (why, problem) = match &e {
                AdminIssueError::NotFound => (
                    e.to_string(),
                    Problem::not_found().with_detail("no such account"),
                ),
                AdminIssueError::Guest | AdminIssueError::Disabled => (
                    e.to_string(),
                    Problem::conflict().with_detail(e.to_string()),
                ),
                AdminIssueError::Store(_) | AdminIssueError::Db(_) => {
                    (SERVER_ERROR.to_owned(), internal(&e))
                }
            };
            entry.failed(&why).await;
            Err(problem)
        }
    }
}
