//! `GET /api/discover` (§11.2).

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use re_ofscp_types::wire::DiscoverResponse;

use super::DiscoverError;
use crate::client::{Peer, client_key};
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
/// anonymous) may see it. Rate-limited per client address (`429`).
pub async fn feed(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    caller: Caller,
    query: QueryParams,
) -> Result<Json<DiscoverResponse>, Problem> {
    let source = client_key(&state.config, &headers, &peer);
    state
        .discover
        .admit(&source, state.verifier.now())
        .map_err(|l| Problem::too_many_requests(l.retry_after))?;
    Ok(Json(state.discover.feed(&caller, &query).await?))
}
