//! The call REST routes (§9.2, §9.6), mounted only on a provider that
//! hosts calls (without them every one answers `404`, §9.1).
//!
//! * `GET …/channels/{channelId}/call`: the snapshot, `{ "state":
//!   "inactive" }` with no call. Anonymous readers welcome; a channel the
//!   caller cannot read, or not of type `call`, is `404`.
//! * `GET /api/dms/{dmId}/call`: signed, remote signers included; the
//!   conversation's call to its caller and callee only (§9.7 *Who is a
//!   participant*), `404` to anyone else, for a conversation with no call
//!   here, and for a malformed `dmId` alike (§7.4).
//! * The moderation routes (`PATCH`/`DELETE …/call/participants/{userRef}`,
//!   `POST …/move`, `POST …/call/end`): signed. Each answers `404` for a
//!   channel the caller cannot read, a channel with no call, and a
//!   `{userRef}` that is not a participant, then `403` for a missing
//!   permission or a failed subset rule (§9.6), in that order. A body is
//!   read only after those (decision 0014), so a malformed one is `400`
//!   only to a caller who passed them.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use ofscp_core::wire::{
    CallMoveRequest, CallParticipant, CallParticipantUpdate, CallScope, CallSnapshot,
};
use ofscp_core::{Actor, DmId, LocalId};
use serde::de::DeserializeOwned;
use tokio::time::Instant;

use super::hub::CallHub;
use super::{CallError, MoveRequest, MoveTarget, ServerFlags};
use crate::AppState;
use crate::groups::Caller;
use crate::groups::access::actions;
use crate::groups::calls::ModeratedChannel;
use crate::object_body::Object;
use crate::problem::Problem;
use crate::profiles::user_ref::resolve_actor;
use crate::signing::Authenticated;
use re_ofscp_types::groups::ChannelType;

/// Largest moderation body accepted (each is a few dozen bytes).
pub const BODY_LIMIT: usize = 4 * 1024;

const PARTICIPANT: &str = "/api/groups/{groupId}/channels/{channelId}/call/participants/{userRef}";

/// The call routes, or none when `calls` is `None`.
pub fn router(calls: Option<&std::sync::Arc<CallHub>>) -> Router<AppState> {
    if calls.is_none() {
        return Router::new();
    }
    Router::new()
        .route(
            "/api/groups/{groupId}/channels/{channelId}/call",
            get(snapshot),
        )
        .route("/api/dms/{dmId}/call", get(direct_snapshot))
        .route(PARTICIPANT, patch(moderate).delete(remove))
        .route(&format!("{PARTICIPANT}/move"), post(move_participant))
        .route(
            "/api/groups/{groupId}/channels/{channelId}/call/end",
            post(end),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

/// The hub, which the router only mounts these routes with.
fn hub(state: &AppState) -> Result<&std::sync::Arc<CallHub>, Problem> {
    state.calls.as_ref().ok_or_else(Problem::not_found)
}

/// Path ids that could be local ids; anything else names nothing.
fn ids(g: &str, c: &str) -> Result<(LocalId, LocalId), Problem> {
    let missing = || Problem::not_found().with_detail("no such channel");
    Ok((
        LocalId::new(g).map_err(|_| missing())?,
        LocalId::new(c).map_err(|_| missing())?,
    ))
}

fn channel_scope(g: &LocalId, c: &LocalId) -> CallScope {
    CallScope::Channel {
        group_id: g.clone(),
        channel_id: c.clone(),
    }
}

/// `GET …/channels/{channelId}/call` (§9.2).
async fn snapshot(
    State(state): State<AppState>,
    caller: Caller,
    Path((g, c)): Path<(String, String)>,
) -> Result<Json<CallSnapshot>, Problem> {
    let hub = hub(&state)?;
    let (gid, cid) = ids(&g, &c)?;
    let (_, channel) = state.groups.read_channel(&caller, &g, &c).await?;
    if channel.kind != ChannelType::Call {
        return Err(Problem::not_found().with_detail("that channel is not a call channel"));
    }
    let call = hub.book().lock().call_for(&channel_scope(&gid, &cid));
    Ok(Json(match call {
        Some(call) => CallSnapshot::Call(Box::new(call)),
        None => CallSnapshot::Inactive,
    }))
}

/// `GET /api/dms/{dmId}/call` (§9.2): the snapshot, to the call's caller
/// and callee only; `404` for anyone else and for a conversation with no
/// call here (§7.4: non-participants answer as unknown).
async fn direct_snapshot(
    State(state): State<AppState>,
    Authenticated(verified): Authenticated,
    Path(dm): Path<String>,
) -> Result<Json<CallSnapshot>, Problem> {
    let hub = hub(&state)?;
    let none = || Problem::not_found().with_detail("no call in that conversation on this provider");
    let dm_id = DmId::parse(&dm).map_err(|_| none())?;
    let call = hub.direct_call(&dm_id, &verified.actor).ok_or_else(none)?;
    Ok(Json(CallSnapshot::Call(Box::new(call))))
}

/// What every participant route finds first, in §9.6's order: the channel
/// (`404` if unreadable), its call and the participant (`404`).
struct Target {
    channel: ModeratedChannel,
    group_id: LocalId,
    channel_id: LocalId,
    participant: Actor,
}

async fn target(
    state: &AppState,
    hub: &CallHub,
    moderator: &Actor,
    (g, c, user_ref): (&str, &str, &str),
) -> Result<Target, Problem> {
    let (group_id, channel_id) = ids(g, c)?;
    let channel = state.groups.moderated_channel(moderator, g, c).await?;
    let no_participant = || Problem::not_found().with_detail("no such call participant");
    let participant = resolve_actor(user_ref, &state.config.domain).ok_or_else(no_participant)?;
    let call = hub
        .book()
        .lock()
        .call_for(&channel_scope(&group_id, &channel_id))
        .ok_or_else(|| Problem::not_found().with_detail("that channel has no call"))?;
    if !call.participants.iter().any(|p| p.user == participant) {
        return Err(no_participant());
    }
    Ok(Target {
        channel,
        group_id,
        channel_id,
        participant,
    })
}

/// `403` unless the moderator holds every one of `actions`, and the subset
/// rule lets it act on the participant (§9.6).
async fn authorize(state: &AppState, t: &Target, needed: &[&str]) -> Result<(), Problem> {
    if let Some(missing) = needed.iter().find(|a| !t.channel.grants(a)) {
        return Err(Problem::forbidden().with_detail(format!("this needs `{missing}`")));
    }
    let may = state
        .groups
        .may_moderate_participant(&t.channel, &t.participant)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "reading a call participant's standing failed");
            Problem::service_unavailable(1)
        })?;
    if may {
        Ok(())
    } else {
        Err(Problem::forbidden().with_detail("you may not moderate this participant"))
    }
}

/// A moderation body, read only once the caller is authorized (decision
/// 0014: a malformed body must not tell an outsider anything), or the
/// problem saying why it is malformed: `415` if it is not JSON, as the
/// other JSON routes answer, else `400`.
fn body<T: DeserializeOwned>(headers: &HeaderMap, bytes: &[u8]) -> Result<T, Problem> {
    if !is_json(headers) {
        return Err(Problem::unsupported_media_type()
            .with_detail("the request body must be `application/json`"));
    }
    serde_json::from_slice::<Object<T>>(bytes)
        .map(|Object(body)| body)
        .map_err(|e| Problem::bad_request().with_detail(format!("invalid request body: {e}")))
}

/// Whether the request says its body is JSON: `application/json` or an
/// `application/*+json` type, parameters aside (what axum's `Json`
/// extractor takes).
fn is_json(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let essence = value.split(';').next().unwrap_or_default().trim();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    let subtype = subtype.trim().to_ascii_lowercase();
    kind.trim().eq_ignore_ascii_case("application")
        && (subtype == "json" || (subtype.len() > 5 && subtype.ends_with("+json")))
}

/// `PATCH …/call/participants/{userRef}` (§9.6). The body is read after
/// the `404`s and only answered `400` to a caller holding `call:mute` or
/// `call:deafen` who may moderate the participant; anyone else is `403`.
async fn moderate(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, user)): Path<(String, String, String)>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Json<CallParticipant>, Problem> {
    let hub = hub(&state)?;
    let by = auth.actor();
    let t = target(&state, hub, by, (&g, &c, &user)).await?;
    let body: CallParticipantUpdate = match body(&headers, &bytes) {
        Ok(body) => body,
        Err(invalid) => {
            if !t.channel.grants(actions::CALL_MUTE) && !t.channel.grants(actions::CALL_DEAFEN) {
                return Err(
                    Problem::forbidden().with_detail("this needs `call:mute` or `call:deafen`")
                );
            }
            authorize(&state, &t, &[]).await?;
            return Err(invalid);
        }
    };
    let mut needed = Vec::new();
    if body.server_muted.is_some() {
        needed.push(actions::CALL_MUTE);
    }
    if body.server_deafened.is_some() {
        needed.push(actions::CALL_DEAFEN);
    }
    authorize(&state, &t, &needed).await?;
    let flags = ServerFlags {
        server_muted: body.server_muted,
        server_deafened: body.server_deafened,
    };
    let mut calls = hub.book().lock();
    let updated = calls
        .set_server_flags(&t.group_id, &t.channel_id, &t.participant, flags, by)
        .map_err(problem)?;
    hub.apply(updated.effects, &HashMap::new());
    drop(calls);
    Ok(Json(updated.participant))
}

/// `DELETE …/call/participants/{userRef}` (§9.6).
async fn remove(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, user)): Path<(String, String, String)>,
) -> Result<StatusCode, Problem> {
    let hub = hub(&state)?;
    let by = auth.actor();
    let t = target(&state, hub, by, (&g, &c, &user)).await?;
    authorize(&state, &t, &[actions::CALL_REMOVE]).await?;
    let now = hub.now();
    let mut calls = hub.book().lock();
    let effects = calls
        .remove(&t.group_id, &t.channel_id, &t.participant, by, now)
        .map_err(problem)?;
    hub.apply(effects, &HashMap::new());
    drop(calls);
    Ok(StatusCode::NO_CONTENT)
}

/// `POST …/call/participants/{userRef}/move` (§9.6). The body is read
/// once the caller is authorized in the source channel (decision 0014).
async fn move_participant(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c, user)): Path<(String, String, String)>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Json<CallParticipant>, Problem> {
    let hub = hub(&state)?;
    // Read before the participant's access to the target is: if an access
    // change reaches the follower between that read and the commit, the
    // follower's re-check may not see the participant in the target yet,
    // so the move asks for one (§9.3, security requirement 5), as a join
    // does (`commands.rs`).
    let epoch = hub.access_epoch();
    let by = auth.actor();
    let t = target(&state, hub, by, (&g, &c, &user)).await?;
    authorize(&state, &t, &[actions::CALL_MOVE]).await?;
    let body: CallMoveRequest = body(&headers, &bytes)?;
    // Registered before the target is read: a `callLimit` change that lands
    // after the read is kept for this move (`call_limit.rs`).
    let limit_read = hub.book().read_limit(&t.group_id, &body.channel_id);
    let to = state
        .groups
        .move_target(by, &t.participant, &g, body.channel_id.as_str())
        .await?;
    // Minted before the lock, for the new session; returned if the move is
    // refused (or is not one: a target the participant cannot enter).
    let ids = super::commands::fresh_ids().map_err(|_| Problem::service_unavailable(1))?;
    let minted = match to {
        MoveTarget::Allowed { .. } => {
            // A mint costs the ICE provider a request, so the mover's token
            // is taken first, from the bucket its joins draw on: moving
            // someone back and forth mints no faster than joining does
            // (0028, *Rate limits*).
            hub.actor_limits
                .take(by, Instant::now())
                .map_err(Problem::too_many_requests)?;
            Some(hub.mint(&ids.session).await.map_err(|e| {
                tracing::warn!(error = %e, "minting a moved session's iceServers failed");
                Problem::service_unavailable(super::hub::ICE_RETRY_AFTER_SECS)
                    .with_detail("the call's relay servers are unavailable; retry")
            })?)
        }
        _ => None,
    };
    let session = ids.session.clone();
    let mut req = MoveRequest {
        group_id: t.group_id.clone(),
        channel_id: t.channel_id.clone(),
        target: t.participant.clone(),
        to_channel: body.channel_id,
        to,
        by: by.clone(),
    };
    let now = hub.now();
    let mut calls = hub.book().lock();
    if let MoveTarget::Allowed { call_limit } = &mut req.to {
        *call_limit = limit_read.resolve(*call_limit);
    }
    let moved = match calls.move_participant(&req, ids, now) {
        Ok(moved) => moved,
        Err(e) => {
            drop(calls);
            if let Some(servers) = minted {
                hub.revoke(servers);
            }
            return Err(problem(e));
        }
    };
    let servers = HashMap::from([(session, minted.unwrap_or_default())]);
    hub.apply(moved.effects, &servers);
    let stale = hub.access_epoch() != epoch;
    drop(calls);
    if stale {
        hub.recheck_later(t.group_id);
    }
    Ok(Json(moved.participant))
}

/// `POST …/call/end` (§9.6): needs `call:end` (the channel's, else the
/// group's, else `moderate`).
async fn end(
    State(state): State<AppState>,
    auth: Authenticated,
    Path((g, c)): Path<(String, String)>,
) -> Result<StatusCode, Problem> {
    let hub = hub(&state)?;
    let by = auth.actor();
    let (gid, cid) = ids(&g, &c)?;
    let channel = state.groups.moderated_channel(by, &g, &c).await?;
    if hub
        .book()
        .lock()
        .call_for(&channel_scope(&gid, &cid))
        .is_none()
    {
        return Err(Problem::not_found().with_detail("that channel has no call"));
    }
    if !channel.grants(actions::CALL_END) {
        return Err(Problem::forbidden().with_detail("this needs `call:end`"));
    }
    let now = hub.now();
    let mut calls = hub.book().lock();
    let effects = calls.end_call(&gid, &cid, by, now).map_err(problem)?;
    hub.apply(effects, &HashMap::new());
    drop(calls);
    Ok(StatusCode::NO_CONTENT)
}

/// The problem for a refused machine step (§2.6).
fn problem(e: CallError) -> Problem {
    let p = match e {
        CallError::BadRequest => Problem::bad_request(),
        CallError::NotFound => Problem::not_found(),
        CallError::Forbidden => Problem::forbidden(),
        CallError::DmRefused => Problem::dm_refused(),
        CallError::DmRequestPending => Problem::dm_request_pending(),
        CallError::Conflict => Problem::conflict(),
        CallError::CallFull => Problem::call_full(),
        CallError::VideoLimit => Problem::video_limit(),
        CallError::TooManyRequests { retry_after_secs } => {
            Problem::too_many_requests(retry_after_secs)
        }
        CallError::ServiceUnavailable {
            retry_after_secs, ..
        } => Problem::service_unavailable(retry_after_secs),
    };
    let detail = match e {
        CallError::NotFound => "no such call participant",
        CallError::BadRequest => "the target is not a call channel of this group",
        CallError::Forbidden => "the participant may not join that channel's call",
        CallError::Conflict => "a suspended participant cannot be moved",
        CallError::CallFull => "the target call is full",
        _ => "the call step was refused",
    };
    p.with_detail(detail)
}
