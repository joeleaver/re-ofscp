//! `POST /api/media` (§5.8) and the attachment routes.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};

use super::config::SERVE_PREFIX;
use super::upload::UploadError;
use super::{form, presign, presign_routes, serve};
use crate::AppState;
use crate::db::DbError;
use crate::problem::Problem;
use crate::signing::{Authenticated, HeldBody};

/// The upload path.
pub const UPLOAD_PATH: &str = "/api/media";

/// The path that starts a two-step upload (`presign.rs`).
pub const UPLOADS_PATH: &str = "/api/media/uploads";

/// Seconds a client is asked to wait when storage is unavailable.
const RETRY_SECS: u64 = 5;

/// The media routes, inside the signature layer: `GET`/`HEAD` of
/// attachment URLs on this server, and `POST /api/media` when storage is
/// configured (`stores`). Its body is bounded by the signature layer's
/// large-body route, not by axum's default limit.
pub fn router(stores: bool) -> Router<AppState> {
    let serving = Router::new().route(
        &format!("{SERVE_PREFIX}/{{token}}/{{name}}"),
        get(serve::serve),
    );
    if stores {
        serving
            .route(UPLOAD_PATH, post(upload).layer(DefaultBodyLimit::disable()))
            .route(UPLOADS_PATH, post(presign_routes::start))
            .route(
                &format!("{}/{{upload_id}}/{{secret}}", presign::PUT_PREFIX),
                put(presign_routes::complete).layer(DefaultBodyLimit::disable()),
            )
    } else {
        serving
    }
}

/// Without storage, `POST /api/media` outside the signature layer: `503`
/// before any body is read.
pub fn unavailable_router() -> Router<AppState> {
    Router::new()
        .route(UPLOAD_PATH, post(unavailable))
        .route(UPLOADS_PATH, post(unavailable))
}

pub(super) async fn unavailable() -> Problem {
    Problem::service_unavailable(RETRY_SECS).with_detail("this provider does not store uploads")
}

/// `POST /api/media`: store a file for the signing local user (§5.8).
///
/// Remote actors get `403` (§5.8 *Where to upload*: a provider MAY refuse
/// them; it hosts uploads for its own users only); the signature layer
/// refuses them before reading the body.
pub async fn upload(
    State(state): State<AppState>,
    auth: Authenticated,
    Extension(held): Extension<HeldBody>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let Some(media) = state.media.as_ref() else {
        return Err(unavailable().await);
    };
    let content_type = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let form = form::parse(content_type, body, media.max_upload_bytes()).await?;
    // Run to completion even if the client goes away: a dropped future
    // would leave the quota charged and a `storing` row behind. The task
    // keeps the body's share of the upload budget while it holds the form.
    let (media, actor) = (media.clone(), actor.clone());
    let attachment = tokio::spawn(async move {
        let result = media.upload(&actor, form).await;
        drop(held);
        result
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "an upload task failed");
        Problem::internal()
    })?
    .map_err(problem)?;
    Ok((StatusCode::CREATED, Json(attachment)).into_response())
}

pub(super) fn problem(e: UploadError) -> Problem {
    match e {
        UploadError::ThumbnailNotImage => Problem::bad_request()
            .with_detail("the thumbnail part must be a PNG, JPEG, GIF, WebP or AVIF image"),
        UploadError::OverQuota => {
            Problem::payload_too_large().with_detail("the upload would exceed your storage quota")
        }
        UploadError::Db(e) if e.is_guest_refusal() => Problem::guest_upgrading(),
        UploadError::Db(DbError::Unavailable(_) | DbError::Contended(_))
        | UploadError::Store(_) => {
            tracing::warn!(error = %class(&e), "storing an upload failed");
            Problem::service_unavailable(RETRY_SECS).with_detail("storage is unavailable")
        }
        UploadError::Db(_) | UploadError::Random(_) => {
            tracing::error!(error = %class(&e), "storing an upload failed");
            Problem::internal()
        }
    }
}

/// What kind of failure `e` is, for the log. A database's own message can
/// repeat stored values, so it is never logged; a store error carries no
/// URL or credential.
fn class(e: &UploadError) -> String {
    match e {
        UploadError::Db(db) => format!("database: {}", db.kind()),
        other => other.to_string(),
    }
}
