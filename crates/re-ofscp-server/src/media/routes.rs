//! `POST /api/media` (§5.8) and the attachment routes.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use super::config::SERVE_PREFIX;
use super::upload::UploadError;
use super::{form, serve};
use crate::AppState;
use crate::db::DbError;
use crate::problem::Problem;
use crate::signing::Authenticated;

/// The upload path.
pub const UPLOAD_PATH: &str = "/api/media";

/// Seconds a client is asked to wait when storage is unavailable.
const RETRY_SECS: u64 = 5;

/// The media routes: `POST /api/media` and `GET`/`HEAD` of attachment
/// URLs on this server.
pub fn router() -> Router<AppState> {
    Router::new().route(UPLOAD_PATH, post(upload)).route(
        &format!("{SERVE_PREFIX}/{{token}}/{{name}}"),
        get(serve::serve),
    )
}

/// `POST /api/media`: store a file for the signing local user (§5.8).
///
/// Remote actors get `403` (§5.8 *Where to upload*: a provider MAY refuse
/// them; it hosts uploads for its own users only). Without storage
/// configured, `503`.
pub async fn upload(
    State(state): State<AppState>,
    auth: Authenticated,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let Some(media) = state.media.as_ref() else {
        return Err(Problem::service_unavailable(RETRY_SECS)
            .with_detail("this provider does not store uploads"));
    };
    let content_type = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let form = form::parse(content_type, body, media.max_upload_bytes()).await?;
    let attachment = media.upload(actor, form).await.map_err(problem)?;
    Ok((StatusCode::CREATED, Json(attachment)).into_response())
}

fn problem(e: UploadError) -> Problem {
    match e {
        UploadError::ThumbnailNotImage => Problem::bad_request()
            .with_detail("the thumbnail part must be a PNG, JPEG, GIF, WebP or AVIF image"),
        UploadError::OverQuota => {
            Problem::payload_too_large().with_detail("the upload would exceed your storage quota")
        }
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
