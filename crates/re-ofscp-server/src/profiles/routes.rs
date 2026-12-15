//! HTTP endpoints for profiles, presence, memberships and privacy (spec
//! §5.1.2, §6).
//!
//! | Route | Auth | Spec |
//! | --- | --- | --- |
//! | `GET /api/me` | signed, local actor | §5.1.2 |
//! | `PATCH /api/me/profile` | signed, local actor | §6.3 |
//! | `PUT /api/me/presence` | signed, local actor | §6.4 |
//! | `GET /api/me/privacy` | signed, local actor | §6.6 |
//! | `PUT /api/me/privacy` | signed, local actor | §6.6 |
//! | `GET /api/users/{userRef}/profile` | any user, or unsigned | §6.2 |
//! | `GET /api/users/{userRef}/presence` | any user, or unsigned | §6.4 |
//! | `GET /api/users/{userRef}/groups` | any user, or unsigned | §6.5 |
//!
//! Local-account endpoints refuse remote signers with `403` (security
//! requirement 1). The viewer endpoints accept local and remote users
//! and unsigned callers (an anonymous viewer, which satisfies only
//! `public`). A signature that fails verification is still `401`, and so is
//! a provider signature (docs/decisions/0021). What each viewer sees follows
//! the subject's privacy settings (§6.1). A viewer who may not see something
//! gets the same answer as if there were nothing to see, never `403`, so a
//! refusal reveals nothing (docs/decisions/0009; spec behaviour settled in lost-conn/ofscp#26).

use axum::Json;
use axum::extract::{Path, State};
use re_ofscp_types::profile::{
    Presence, PresenceUpdate, PrivacySettings, PrivacyUpdate, ProfileUpdate, UserAccount,
    UserGroups, UserProfile,
};
use serde_json::Map;

use super::avatar::{self, AvatarClaim};
use super::validate::{self, Invalid};
use super::{SetPresenceError, StoredProfile, render_privacy, user_ref};
use crate::AppState;
use crate::db::DbError;
use crate::media::refs::STALE_SECS;
use crate::object_body::Object;
use crate::privacy::Viewer;
use crate::problem::Problem;
use crate::signing::{Authenticated, MaybeAuthenticated};

/// Largest body accepted by the profile, presence and privacy updates:
/// room for two full actor lists (§6.6) with metadata, far below the
/// signed-body cap.
pub const PROFILE_BODY_LIMIT: usize = 256 * 1024;

/// A storage error of a write: `503` for a guest's guard refusing it
/// (docs/decisions/0040), else `500`.
fn db_problem(e: DbError) -> Problem {
    Problem::guest_refusal(&e).unwrap_or_else(|| internal(e))
}

fn internal(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "profile operation failed");
    Problem::internal()
}

fn bad_request(e: Invalid) -> Problem {
    Problem::bad_request().with_detail(e.0)
}

/// The one answer for every `{userRef}` this provider cannot serve:
/// malformed, another provider's user, unknown, or disabled.
fn no_such_user() -> Problem {
    Problem::not_found().with_detail("no such user on this provider")
}

/// The active local user `user_ref` names.
async fn subject(state: &AppState, user_ref: &str) -> Result<StoredProfile, Problem> {
    state
        .profiles
        .hosted_subject(user_ref)
        .await
        .map_err(internal)?
        .ok_or_else(no_such_user)
}

/// The caller's own active profile. A signer whose account is gone (it was
/// disabled mid-request) gets `401`, as its keys no longer verify.
async fn own_profile(state: &AppState, handle: &str) -> Result<StoredProfile, Problem> {
    state
        .profiles
        .store
        .profile(handle)
        .await
        .map_err(internal)?
        .ok_or_else(|| Problem::unauthorized().with_detail("this account is not active"))
}

/// `GET /api/me` (§5.1.2): the caller's `UserAccount`.
pub async fn me(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<UserAccount>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let profile = own_profile(&state, actor.handle()).await?;
    Ok(Json(UserAccount {
        profile: state.profiles.render(profile, true),
        settings: Map::new(),
    }))
}

/// `PATCH /api/me/profile` (§6.3): update the caller's profile and return
/// it, bio included.
pub async fn update_profile(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(Object(update)): Json<Object<ProfileUpdate>>,
) -> Result<Json<UserProfile>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let changes = validate::profile_update(&update).map_err(bad_request)?;
    let media = state.media.as_deref();
    // A new avatar is claimed before it is written; any change of avatar
    // has the sweeper recheck the other uploads the avatar held, first shortly
    // after the write (in case the word after it is lost), then at once.
    let claim = match changes.avatar.as_deref() {
        Some(url) if !url.is_empty() => avatar::claim(media, actor, url).await?,
        _ => AvatarClaim::none(),
    };
    let changes_avatar = changes.avatar.is_some();
    if changes_avatar {
        let later = state.verifier.now().saturating_add(STALE_SECS);
        avatar::release(media, actor.handle(), &claim, later).await?;
    }
    let now = state.verifier.now();
    avatar::check_fresh(&claim, now)?;
    let profile = state
        .profiles
        .store
        .update_profile(actor.handle(), &changes, now)
        .await
        .map_err(db_problem)?
        .ok_or_else(|| Problem::unauthorized().with_detail("this account is not active"))?;
    if changes_avatar && let Err(e) = avatar::release(media, actor.handle(), &claim, now).await {
        // Already told to recheck shortly: only the removal is delayed.
        tracing::warn!(status = %e.status(), "releasing a former avatar failed");
    }
    Ok(Json(state.profiles.render(profile, true)))
}

/// `PUT /api/me/presence` (§6.4): replace the caller's explicit presence,
/// fan it out to WebSocket subscribers (§7.5), and return their own
/// presence as viewers they admit would see it.
pub async fn set_presence(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(Object(update)): Json<Object<PresenceUpdate>>,
) -> Result<Json<Presence>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let now = state.verifier.now();
    match state.profiles.set_presence(actor, &update, now).await {
        Ok(presence) => Ok(Json(presence)),
        Err(SetPresenceError::Invalid(e)) => Err(bad_request(e)),
        Err(SetPresenceError::Db(e)) => Err(db_problem(e)),
    }
}

/// `GET /api/me/privacy` (§6.6).
pub async fn privacy(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<PrivacySettings>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let privacy = state
        .profiles
        .store
        .privacy(actor.handle())
        .await
        .map_err(internal)?;
    Ok(Json(render_privacy(privacy)))
}

/// `PUT /api/me/privacy` (§6.6): change the given settings, leave the rest,
/// and return them all.
pub async fn update_privacy(
    State(state): State<AppState>,
    auth: Authenticated,
    Json(Object(update)): Json<Object<PrivacyUpdate>>,
) -> Result<Json<PrivacySettings>, Problem> {
    let actor = auth.local_actor(&state.config.domain)?;
    let store = &state.profiles.store;
    // Validated against what is stored; if a concurrent first save created
    // the settings meanwhile, validate again against those
    // (see `ProfileStore::update_privacy`).
    for _ in 0..PRIVACY_ATTEMPTS {
        let current = store.privacy(actor.handle()).await.map_err(internal)?;
        let changes = validate::privacy_update(&update, &current.allow, &current.deny)
            .map_err(bad_request)?;
        let now = state.verifier.now();
        if let Some(privacy) = store
            .update_privacy(actor.handle(), &changes, &current, now)
            .await
            .map_err(db_problem)?
        {
            // Who may see the caller's presence may have changed: live
            // subscribers get what they may see now (§7.5).
            state.profiles.privacy_changed(actor);
            return Ok(Json(render_privacy(privacy)));
        }
    }
    Err(Problem::conflict().with_detail("privacy settings are being changed concurrently; retry"))
}

/// How often `PUT /api/me/privacy` re-validates after losing a first-save
/// race before giving up with `409`.
const PRIVACY_ATTEMPTS: usize = 4;

/// `GET /api/users/{userRef}/profile` (§6.2).
pub async fn user_profile(
    State(state): State<AppState>,
    auth: MaybeAuthenticated,
    Path(user_ref): Path<String>,
) -> Result<Json<UserProfile>, Problem> {
    let profile = subject(&state, &user_ref).await?;
    let viewer = Viewer::from_verified(auth.0.as_ref());
    let shown = state
        .profiles
        .profile_for(profile, &viewer)
        .await
        .map_err(internal)?;
    Ok(Json(shown))
}

/// `GET /api/users/{userRef}/presence` (§6.4). The subject check is
/// [`crate::profiles::Profiles::presence_view`]'s, the one the WebSocket
/// fan-out uses (§7.5), so a disabled user is `404` here exactly when
/// their presence subscriptions end.
pub async fn user_presence(
    State(state): State<AppState>,
    auth: MaybeAuthenticated,
    Path(user_ref): Path<String>,
) -> Result<Json<Presence>, Problem> {
    let profiles = &state.profiles;
    let handle = user_ref::local_handle(&user_ref, &profiles.domain).ok_or_else(no_such_user)?;
    let viewer = Viewer::from_verified(auth.0.as_ref());
    let shown = profiles
        .presence_for(&handle, &viewer)
        .await
        .map_err(internal)?
        .ok_or_else(no_such_user)?;
    Ok(Json(shown))
}

/// `GET /api/users/{userRef}/groups` (§6.5).
pub async fn user_groups(
    State(state): State<AppState>,
    auth: MaybeAuthenticated,
    Path(user_ref): Path<String>,
) -> Result<Json<UserGroups>, Problem> {
    let profile = subject(&state, &user_ref).await?;
    let viewer = Viewer::from_verified(auth.0.as_ref());
    let shown = state
        .profiles
        .groups_for(&profile.handle, &viewer)
        .await
        .map_err(internal)?;
    Ok(Json(shown))
}
