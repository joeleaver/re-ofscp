//! HTTP endpoints for groups and channels (spec §5.5) and tiers (§11.1).
//!
//! | Route | Auth | Who |
//! | --- | --- | --- |
//! | `POST /api/groups` | signed | local actors (provider policy) |
//! | `GET /api/groups/{g}` | optional | anyone for `public`/`discoverable`, else members |
//! | `PATCH /api/groups/{g}` | signed | `manage` |
//! | `DELETE /api/groups/{g}` | signed | owner |
//! | membership (§5.7) | signed | see `member_routes.rs` |
//! | `GET /api/groups/{g}/channels` | optional | group readers; unreadable channels omitted |
//! | `POST /api/groups/{g}/channels` | signed | `manage` |
//! | `GET /api/groups/{g}/channels/{c}` | optional | effective read access (§11.3) |
//! | `PATCH /api/groups/{g}/channels/{c}` | signed | read access, then `manage` |
//! | `DELETE /api/groups/{g}/channels/{c}` | signed | read access, then `manage` |
//! | `GET /api/tiers` | none | anyone |
//!
//! Remote actors (§8.2) use every route but group creation exactly as
//! local ones do, by their full `handle@domain`. On the single-channel
//! routes a channel the caller cannot read, for any §11.3 reason (an
//! unreadable group included), is `404`, as one that does not exist
//! (lost-conn/ofscp#26). Group-level routes answer an unreadable group
//! `403`. A provider signature is `401` on every route, the optional
//! ones included (docs/decisions/0021).

use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use re_ofscp_types::groups::{
    Channel, ChannelCreateRequest, ChannelList, ChannelUpdateRequest, Group, GroupCreateRequest,
    GroupUpdateRequest, Tier, TierInfo, TiersResponse,
};

use super::Caller;
use super::ops::GroupError;
use crate::AppState;
use crate::object_body::Object;
use crate::problem::Problem;
use crate::signing::{Authenticated, Verified};

/// Longest local id (§2.2); longer path segments cannot name anything.
const MAX_LOCAL_ID: usize = 128;

/// `Retry-After` while as many changes as may run at once are running.
const BUSY_RETRY_SECS: u64 = 1;

/// `Retry-After` when what an operation did is unknown: by then the
/// database is usually back, and a retry meets the ordinary rules.
const UNKNOWN_RETRY_SECS: u64 = 1;

impl From<GroupError> for Problem {
    fn from(e: GroupError) -> Self {
        match e {
            GroupError::NotFound(d) => Problem::not_found().with_detail(d),
            GroupError::Forbidden(d) => Problem::forbidden().with_detail(d),
            GroupError::Invalid(i) => Problem::bad_request().with_detail(i.0),
            GroupError::Conflict(d) => Problem::conflict().with_detail(d),
            GroupError::Busy => Problem::service_unavailable(BUSY_RETRY_SECS)
                .with_detail(GroupError::Busy.to_string()),
            GroupError::Slow => Problem::service_unavailable(BUSY_RETRY_SECS)
                .with_detail(GroupError::Slow.to_string()),
            GroupError::OverShare => Problem::too_many_requests(BUSY_RETRY_SECS)
                .with_detail(GroupError::OverShare.to_string()),
            GroupError::RateLimited(l) => Problem::too_many_requests(l.retry_after)
                .with_detail(GroupError::RateLimited(l).to_string()),
            // Never `500`: the operation may have had its whole effect, may
            // have it later, or none (decision 0014, "Outcomes").
            GroupError::Unknown(e) if e.is_guest_refusal() => Problem::guest_upgrading(),
            GroupError::Unknown(e) => {
                tracing::error!(error = %e, "group operation's outcome is unknown");
                Problem::service_unavailable(UNKNOWN_RETRY_SECS)
            }
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = std::convert::Infallible;

    /// The verified actor, or an anonymous viewer when the request carried
    /// no signing headers at all. A provider-signed request never gets
    /// here: it is a signed request, never an anonymous viewer, and the
    /// signature middleware already answered it `403` or `401` (§4.5
    /// *Anonymous viewers*, §8 *Authorization*, lost-conn/ofscp#42).
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(match parts.extensions.get::<Verified>() {
            Some(v) => Caller::Actor(v.actor.clone()),
            None => Caller::Anonymous,
        })
    }
}

/// A path id that could be a local id; anything else names nothing.
pub(super) fn local_id(id: &str, what: &'static str) -> Result<(), Problem> {
    let ok = !id.is_empty()
        && id.len() <= MAX_LOCAL_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(Problem::not_found().with_detail(what))
    }
}

pub(super) fn group_id(id: &str) -> Result<(), Problem> {
    local_id(id, "no such group")
}

/// Both ids of a single-channel route. Any bad one is answered as a
/// missing channel, the one `404` body these routes give (§11.3).
fn channel_ids(g: &str, c: &str) -> Result<(), Problem> {
    local_id(g, "no such channel")?;
    local_id(c, "no such channel")
}

/// `POST /api/groups` (§5.5): `201` with the new group.
pub async fn create_group(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(Object(req)): Json<Object<GroupCreateRequest>>,
) -> Result<Response, Problem> {
    let owner = auth.local_actor(&state.config.domain)?;
    let now = state.verifier.now();
    let group = state.groups.create_group(owner, req, now).await?;
    Ok((StatusCode::CREATED, Json(group)).into_response())
}

/// `GET /api/groups/{groupId}` (§5.5). The body carries the caller's own
/// `membership`, so it is never stored by a shared cache.
pub async fn get_group(
    State(state): State<AppState>,
    caller: Caller,
    Path(g): Path<String>,
) -> Result<Response, Problem> {
    group_id(&g)?;
    let group: Group = state.groups.get_group(&caller, &g).await?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "private, no-cache")],
        Json(group),
    )
        .into_response())
}

/// `PATCH /api/groups/{groupId}` (§5.5).
pub async fn update_group(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(g): Path<String>,
    Json(Object(patch)): Json<Object<GroupUpdateRequest>>,
) -> Result<Json<Group>, Problem> {
    let actor = auth.actor();
    group_id(&g)?;
    let now = state.verifier.now();
    Ok(Json(
        state.groups.update_group(actor, &g, &patch, now).await?,
    ))
}

/// `DELETE /api/groups/{groupId}` (§5.5): `204`.
pub async fn delete_group(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(g): Path<String>,
) -> Result<StatusCode, Problem> {
    let actor = auth.actor();
    group_id(&g)?;
    state.groups.delete_group(actor, &g).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/groups/{groupId}/channels` (§5.5).
pub async fn list_channels(
    State(state): State<AppState>,
    caller: Caller,
    Path(g): Path<String>,
) -> Result<Json<ChannelList>, Problem> {
    group_id(&g)?;
    let items = state.groups.list_channels(&caller, &g).await?;
    Ok(Json(ChannelList { items }))
}

/// `POST /api/groups/{groupId}/channels` (§5.5): `201` with the channel.
pub async fn create_channel(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(g): Path<String>,
    Json(Object(req)): Json<Object<ChannelCreateRequest>>,
) -> Result<Response, Problem> {
    let actor = auth.actor();
    group_id(&g)?;
    let now = state.verifier.now();
    let channel = state.groups.create_channel(actor, &g, req, now).await?;
    Ok((StatusCode::CREATED, Json(channel)).into_response())
}

/// `GET /api/groups/{groupId}/channels/{channelId}` (§5.5).
pub async fn get_channel(
    State(state): State<AppState>,
    caller: Caller,
    Path((g, c)): Path<(String, String)>,
) -> Result<Json<Channel>, Problem> {
    channel_ids(&g, &c)?;
    Ok(Json(state.groups.get_channel(&caller, &g, &c).await?))
}

/// `PATCH /api/groups/{groupId}/channels/{channelId}` (§5.5).
pub async fn update_channel(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c)): Path<(String, String)>,
    Json(Object(patch)): Json<Object<ChannelUpdateRequest>>,
) -> Result<Json<Channel>, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    let now = state.verifier.now();
    Ok(Json(
        state
            .groups
            .update_channel(actor, &g, &c, &patch, now)
            .await?,
    ))
}

/// `DELETE /api/groups/{groupId}/channels/{channelId}` (§5.5): `204`.
pub async fn delete_channel(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c)): Path<(String, String)>,
) -> Result<StatusCode, Problem> {
    let actor = auth.actor();
    channel_ids(&g, &c)?;
    state.groups.delete_channel(actor, &g, &c).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What each tier means, for `GET /api/tiers`.
fn describe(tier: Tier) -> (&'static str, &'static str) {
    match tier {
        Tier::Private => ("Private", "Members only. Joining is by invitation only."),
        Tier::Group => (
            "Group",
            "Members only. Joining follows the group's join policy.",
        ),
        Tier::Public => (
            "Public",
            "Anyone with the link can read, without signing in. Posting needs membership.",
        ),
        Tier::Discoverable => (
            "Discoverable",
            "Public, and may be recommended to people looking for something new.",
        ),
    }
}

/// `GET /api/tiers` (§11.1): the tiers this provider supports.
pub async fn tiers() -> Json<TiersResponse> {
    Json(TiersResponse {
        tiers: Tier::ALL
            .into_iter()
            .map(|t| {
                let (name, description) = describe(t);
                TierInfo {
                    id: t.as_str().to_owned(),
                    name: name.to_owned(),
                    description: description.to_owned(),
                }
            })
            .collect(),
    })
}
