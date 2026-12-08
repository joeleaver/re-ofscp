//! `GET /api/providers`: the known-providers list, when the operator
//! shares it (spec §8.6; docs/decisions/0030).

use axum::Json;
use axum::extract::State;
use re_ofscp_types::wire::{KnownProvider, ProvidersResponse};

use crate::timefmt::timestamp;
use crate::{AppState, Problem};

/// `GET /api/providers`: `403` unless `SHARE_KNOWN_PROVIDERS` is on;
/// otherwise every entry the federation policy permits now, by domain.
/// Unsigned or signed alike: the list is the same for everyone.
pub async fn list(State(state): State<AppState>) -> Result<Json<ProvidersResponse>, Problem> {
    if !state.config.share_known_providers {
        return Err(
            Problem::forbidden().with_detail("this provider does not share its known providers")
        );
    }
    let peers = state.peers.permitted().await.map_err(|e| {
        tracing::error!(error = %e, "reading the known-providers list failed");
        Problem::internal()
    })?;
    Ok(Json(ProvidersResponse {
        providers: peers
            .into_iter()
            .map(|p| KnownProvider {
                domain: p.domain,
                name: (!p.name.is_empty()).then_some(p.name),
                added_at: Some(timestamp(p.added_at)),
            })
            .collect(),
        metadata: Vec::new(),
    }))
}
