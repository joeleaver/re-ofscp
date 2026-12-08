//! `GET /api/discover` (§11.2).

use axum::Json;
use axum::extract::State;
use re_ofscp_types::wire::DiscoverResponse;

use super::DiscoverError;
use crate::groups::Caller;
use crate::query::QueryParams;
use crate::{AppState, Problem};

/// Seconds a client waits before retrying after a database failure.
const RETRY_SECS: u64 = 5;

impl From<DiscoverError> for Problem {
    fn from(e: DiscoverError) -> Self {
        match e {
            DiscoverError::Invalid(i) => Problem::bad_request().with_detail(i.0),
            DiscoverError::Db(e) => {
                tracing::error!(error = %e, "compiling the discovery feed failed");
                Problem::service_unavailable(RETRY_SECS)
            }
        }
    }
}

/// `GET /api/discover`: one page of the feed, as the caller (signed or
/// anonymous) may see it.
pub async fn feed(
    State(state): State<AppState>,
    caller: Caller,
    query: QueryParams,
) -> Result<Json<DiscoverResponse>, Problem> {
    Ok(Json(state.discover.feed(&caller, &query).await?))
}
