//! The known-providers list, for admins (spec §8.6, docs/decisions/0034).
//!
//! Reading it needs `read_only`; adding and removing entries `operator`,
//! as for federation rules. Whether the list is shared is configuration
//! (`SHARE_KNOWN_PROVIDERS`), not a switch here: see the decision record.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use re_ofscp_types::admin::AdminRole;
use re_ofscp_types::peers::{
    AddKnownProvider, KnownProviderView, KnownProvidersView, MAX_KNOWN_PROVIDERS,
};

use super::{SERVER_ERROR, internal};
use crate::AppState;
use crate::admin::auth::AdminCtx;
use crate::federation::{Decision, UNKNOWN_RETRY_SECS};
use crate::peers::store::StoredPeer;
use crate::peers::{Added, PeerError};
use crate::problem::Problem;
use crate::secret_body::SecretBody;
use crate::timefmt::rfc3339;

fn view(p: &StoredPeer, decision: Decision) -> KnownProviderView {
    KnownProviderView {
        domain: p.domain.to_string(),
        source: p.source,
        name: p.name.clone(),
        note: p.note.clone(),
        added_by: p.added_by.clone(),
        added_at: rfc3339(p.added_at),
        last_seen_at: rfc3339(p.last_seen_at),
        denied: decision == Decision::Denied,
    }
}

fn peer_problem(e: &PeerError) -> Problem {
    match e {
        PeerError::Invalid(d) => Problem::bad_request().with_detail(d.clone()),
        PeerError::Denied | PeerError::Duplicate | PeerError::Full => {
            Problem::conflict().with_detail(e.to_string())
        }
        PeerError::NotFound => Problem::not_found().with_detail(e.to_string()),
        PeerError::PolicyUnknown => Problem::service_unavailable(UNKNOWN_RETRY_SECS)
            .with_detail("the federation policy is still loading; retry shortly"),
        PeerError::Db(_) => internal(e),
    }
}

/// The audit detail for a failure: database messages can echo query text.
fn peer_why(e: &PeerError) -> String {
    match e {
        PeerError::Db(_) => SERVER_ERROR.to_owned(),
        other => other.to_string(),
    }
}

/// `GET /api/admin/known-providers`: every entry, denied ones included.
pub async fn list(
    State(state): State<AppState>,
    ctx: AdminCtx,
) -> Result<Json<KnownProvidersView>, Problem> {
    ctx.require(&state, AdminRole::ReadOnly, "known_provider.list", "")
        .await?;
    let all = state.peers.all().await.map_err(internal)?;
    Ok(Json(KnownProvidersView {
        shared: state.config.share_known_providers,
        capacity: MAX_KNOWN_PROVIDERS,
        providers: all.iter().map(|(p, d)| view(p, *d)).collect(),
    }))
}

/// `POST /api/admin/known-providers` (operator): `201` with a new entry,
/// or `200` with a federated entry now pinned as manual.
pub async fn add(
    State(state): State<AppState>,
    ctx: AdminCtx,
    SecretBody(req): SecretBody<AddKnownProvider>,
) -> Result<Response, Problem> {
    let target = audit_target(&req.domain);
    ctx.require(&state, AdminRole::Operator, "known_provider.add", &target)
        .await?;
    let note = req.note.as_deref().unwrap_or("").trim().to_owned();
    let entry = ctx
        .begin(&state, "known_provider.add", &target, &note)
        .await?;
    match state.peers.add(&req, &ctx.admin.username, ctx.now).await {
        Ok(Added::Created(p)) => {
            entry.ok("added").await;
            let body = Json(view(&p, Decision::Permitted));
            Ok((StatusCode::CREATED, body).into_response())
        }
        Ok(Added::Pinned(p)) => {
            entry.ok("pinned a federated entry").await;
            Ok((StatusCode::OK, Json(view(&p, Decision::Permitted))).into_response())
        }
        Err(e) => {
            entry.failed(&peer_why(&e)).await;
            Err(peer_problem(&e))
        }
    }
}

/// `DELETE /api/admin/known-providers/{domain}` (operator). `204`.
pub async fn remove(
    State(state): State<AppState>,
    ctx: AdminCtx,
    Path(domain): Path<String>,
) -> Result<StatusCode, Problem> {
    let target = audit_target(&domain);
    ctx.require(
        &state,
        AdminRole::Operator,
        "known_provider.remove",
        &target,
    )
    .await?;
    let entry = ctx
        .begin(&state, "known_provider.remove", &target, "")
        .await?;
    match state.peers.remove(&domain).await {
        Ok(p) => {
            entry.ok(&format!("was {}", p.source.as_str())).await;
            Ok(StatusCode::NO_CONTENT)
        }
        Err(e) => {
            entry.failed(&peer_why(&e)).await;
            Err(peer_problem(&e))
        }
    }
}

/// The audit log's target for a domain an admin named: its canonical
/// authority, or the trimmed text when it is not one.
fn audit_target(raw: &str) -> String {
    re_ofscp_types::Authority::canonicalize(raw.trim())
        .map(|a| a.to_string())
        .unwrap_or_else(|_| raw.trim().to_owned())
}
