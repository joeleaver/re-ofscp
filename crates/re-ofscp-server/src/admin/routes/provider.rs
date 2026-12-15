//! The provider's icon, for admins (§3.1 `provider.icon`;
//! docs/decisions/0029 *Provider icon*; `provider_icon`).
//!
//! Reading it needs `read_only`; setting and removing it `owner`, like
//! the federation mode: the icon is shown beside every user's handle on
//! every other provider, so it speaks for the whole provider.
//!
//! `PUT` takes the image's bytes as the whole body (its `Content-Type` is
//! only a hint: the type is confirmed from the bytes), up to
//! `MEDIA_MAX_UPLOAD_BYTES`; this one route reads past the admin API's
//! JSON body limit. CSRF protection is the admin session's, as for every
//! admin mutation (`admin/auth.rs`): a cross-site form can send a body but
//! not the `X-CSRF-Token` header.

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use http_body_util::LengthLimitError;
use re_ofscp_types::admin::AdminRole;
use re_ofscp_types::provider::{ProviderIconState, ProviderIconView};

use super::{SERVER_ERROR, internal};
use crate::AppState;
use crate::admin::auth::AdminCtx;
use crate::db::DbError;
use crate::media::sniff;
use crate::media::upload::UploadError;
use crate::problem::Problem;
use crate::provider_icon::store::StoredIcon;
use crate::provider_icon::{IconError, ProviderIcon};
use crate::timefmt::rfc3339;

/// The audit target of every icon action.
const TARGET: &str = "icon";

/// Seconds an admin is asked to wait when storage is unavailable.
const RETRY_SECS: u64 = 5;

fn view(icons: &ProviderIcon, icon: &StoredIcon) -> ProviderIconView {
    ProviderIconView {
        url: icon.url.clone(),
        in_discovery: icons.served(&icon.url),
        set_by: icon.set_by.clone(),
        set_at: rfc3339(icon.set_at),
    }
}

fn state_view(icons: &ProviderIcon, icon: Option<&StoredIcon>) -> ProviderIconState {
    ProviderIconState {
        media: icons.media().is_some(),
        max_bytes: icons.media().map(|m| m.max_upload_bytes() as u64),
        icon: icon.map(|i| view(icons, i)),
    }
}

fn unavailable() -> Problem {
    Problem::service_unavailable(RETRY_SECS).with_detail("storage is unavailable; retry shortly")
}

fn db_problem(e: &DbError) -> Problem {
    match e {
        DbError::Unavailable(_) | DbError::Contended(_) => unavailable(),
        DbError::GuestUpgrading(_) | DbError::GuestUpgraded { .. } => Problem::guest_upgrading(),
        _ => internal(e.kind()),
    }
}

fn icon_problem(e: &IconError) -> Problem {
    match e {
        IconError::NoMedia => Problem::conflict().with_detail(e.to_string()),
        IconError::NotImage => Problem::bad_request().with_detail(e.to_string()),
        IconError::Vanished | IconError::Slow => {
            Problem::service_unavailable(RETRY_SECS).with_detail(e.to_string())
        }
        IconError::Upload(UploadError::Db(db)) | IconError::Db(db) => db_problem(db),
        IconError::Upload(UploadError::Store(_)) => unavailable(),
        IconError::Upload(_) | IconError::Publish(_) => internal(e),
    }
}

/// The audit detail for a failure: database messages can echo query text.
fn icon_why(e: &IconError) -> String {
    match e {
        IconError::Db(_) | IconError::Upload(_) | IconError::Publish(_) => SERVER_ERROR.to_owned(),
        other => other.to_string(),
    }
}

/// `GET /api/admin/provider/icon` (read_only).
pub async fn get_icon(
    State(state): State<AppState>,
    ctx: AdminCtx,
) -> Result<Json<ProviderIconState>, Problem> {
    ctx.require(&state, AdminRole::ReadOnly, "provider.icon_get", TARGET)
        .await?;
    let icons = &state.provider_icon;
    let icon = icons.current().await.map_err(|e| db_problem(&e))?;
    Ok(Json(state_view(icons, icon.as_ref())))
}

/// Read the whole `body`, refusing one over `limit` bytes with `413`.
async fn read_image(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<bytes::Bytes, Problem> {
    let too_large = || {
        Problem::payload_too_large().with_detail(format!("the icon may be at most {limit} bytes"))
    };
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return Err(too_large());
    }
    match axum::body::to_bytes(body, limit).await {
        Ok(b) if b.is_empty() => {
            Err(Problem::bad_request().with_detail("the body must be the icon's image"))
        }
        Ok(b) => Ok(b),
        Err(e) => {
            let over = std::error::Error::source(&e)
                .is_some_and(|s| s.downcast_ref::<LengthLimitError>().is_some());
            match over {
                true => Err(too_large()),
                false => Err(Problem::bad_request().with_detail("the body could not be read")),
            }
        }
    }
}

/// `PUT /api/admin/provider/icon` (owner): set the icon to the image in
/// the body. `200` with the new state.
pub async fn set_icon(
    State(state): State<AppState>,
    ctx: AdminCtx,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<ProviderIconState>, Problem> {
    ctx.require(&state, AdminRole::Owner, "provider.icon_set", TARGET)
        .await?;
    let icons = state.provider_icon.clone();
    let limit = match icons.media() {
        Some(m) => m.max_upload_bytes(),
        None => {
            let e = IconError::NoMedia;
            let entry = ctx.begin(&state, "provider.icon_set", TARGET, "").await?;
            entry.failed(&icon_why(&e)).await;
            return Err(icon_problem(&e));
        }
    };
    let bytes = read_image(&headers, body, limit).await?;
    let declared = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(sniff::essence);
    let detail = format!("{} bytes", bytes.len());
    let entry = ctx
        .begin(&state, "provider.icon_set", TARGET, &detail)
        .await?;
    // Run to completion even if the admin goes away: a dropped change
    // would leave its upload pending for the sweeper and the release
    // unasked for.
    let by = ctx.admin.username.clone();
    let task = {
        let icons = icons.clone();
        tokio::spawn(async move { icons.set(&by, bytes, declared).await })
    };
    let result = task.await.map_err(|e| {
        tracing::error!(error = %e, "setting the provider icon panicked");
        Problem::internal()
    });
    match result {
        Ok(Ok(icon)) => {
            entry.ok(&format!("upload {}", icon.upload_id)).await;
            Ok(Json(state_view(&icons, Some(&icon))))
        }
        Ok(Err(e)) => {
            entry.failed(&icon_why(&e)).await;
            Err(icon_problem(&e))
        }
        Err(p) => {
            entry.failed(SERVER_ERROR).await;
            Err(p)
        }
    }
}

/// `DELETE /api/admin/provider/icon` (owner): remove the icon. `204`,
/// whether or not one was set.
pub async fn remove_icon(
    State(state): State<AppState>,
    ctx: AdminCtx,
) -> Result<StatusCode, Problem> {
    ctx.require(&state, AdminRole::Owner, "provider.icon_remove", TARGET)
        .await?;
    let entry = ctx
        .begin(&state, "provider.icon_remove", TARGET, "")
        .await?;
    let icons = state.provider_icon.clone();
    let result = tokio::spawn(async move { icons.remove().await })
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "removing the provider icon panicked");
            Problem::internal()
        });
    match result {
        Ok(Ok(Some(old))) => {
            entry.ok(&format!("was upload {}", old.upload_id)).await;
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(Ok(None)) => {
            entry.ok("none was set").await;
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(Err(e)) => {
            entry.failed(&icon_why(&e)).await;
            Err(icon_problem(&e))
        }
        Err(p) => {
            entry.failed(SERVER_ERROR).await;
            Err(p)
        }
    }
}
