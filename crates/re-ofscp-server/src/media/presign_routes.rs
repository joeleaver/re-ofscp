//! `POST /api/media/uploads` and the `PUT` to its `uploadUrl` (§5.8
//! *Pre-signed uploads (Optional)*; `presign.rs`).

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::presign::{CompleteError, StartError, UploadRequest};
use super::routes::{problem, unavailable};
use crate::AppState;
use crate::object_body::Object;
use crate::problem::Problem;
use crate::signing::{Authenticated, large_body_problem};

/// `POST /api/media/uploads`: start a two-step upload for the signing
/// local user. Remote actors get `403`, as for `POST /api/media`.
pub async fn start(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(Object(req)): Json<Object<UploadRequest>>,
) -> Result<Response, Problem> {
    let actor = auth.local_actor(&state.config.domain)?.clone();
    let Some(media) = state.media.clone() else {
        return Err(unavailable().await);
    };
    // Run to completion even if the client goes away, as `POST
    // /api/media` does: a dropped future would leave a charge behind.
    let started = tokio::spawn(async move { media.start_upload(&actor, req).await })
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "a start-upload task failed");
            Problem::internal()
        })?;
    match started {
        Ok(started) => Ok((StatusCode::CREATED, Json(started)).into_response()),
        Err(StartError::Invalid(why)) => Err(Problem::bad_request().with_detail(why)),
        Err(StartError::TooLarge) => Err(Problem::payload_too_large()
            .with_detail("the file is larger than this provider's upload limit")),
        Err(StartError::Upload(e)) => Err(problem(e)),
    }
}

/// `PUT {uploadUrl}`: the bytes of a two-step upload. Unsigned: the URL is
/// the capability. The upload is found before any of the body is read, the
/// body is refused with `413` past the declared size, and it is charged to
/// the upload budget under its uploader's name.
pub async fn complete(
    State(state): State<AppState>,
    Path((upload_id, secret)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    let Some(media) = state.media.clone() else {
        return Err(unavailable().await);
    };
    let up = media.awaiting(&upload_id, &secret).await.map_err(refused)?;
    // No more than was declared: a longer body could only mismatch.
    let route = media.put_bodies();
    let at_most = usize::try_from(up.size())
        .unwrap_or(usize::MAX)
        .min(route.limit());
    let (bytes, held) = route
        .read_at_most(up.uploader(), &headers, body, at_most)
        .await
        .map_err(|e| large_body_problem(e, at_most))?;
    let done = tokio::spawn(async move {
        let result = media.complete_upload(up, bytes).await;
        drop(held);
        result
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "a complete-upload task failed");
        Problem::internal()
    })?;
    done.map_err(refused)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn refused(e: CompleteError) -> Problem {
    match e {
        CompleteError::NotFound => Problem::not_found(),
        CompleteError::Done => {
            Problem::conflict().with_detail("this upload's bytes were already sent")
        }
        CompleteError::Mismatch(_) | CompleteError::NotConfirmed(_) => {
            Problem::bad_request().with_detail(e.to_string())
        }
        CompleteError::Upload(e) => problem(e),
    }
}
