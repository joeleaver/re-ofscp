//! HTTP endpoints for accounts and keys (spec §4.1–§4.7).
//!
//! | Route | Auth | Spec |
//! | --- | --- | --- |
//! | `POST /api/auth/register` | none, or an account invite | §4.1.1 (open, invite or closed mode) |
//! | `POST /api/auth/login` | none | §4.1.2 |
//! | `POST /api/auth/recover`, `/recover/confirm` | none | §4.1.3 (`recovery::routes`) |
//! | `POST /api/auth/device-keys` | bootstrap token | §4.3.1 |
//! | `GET /api/auth/device-keys` | signed, local actor | §4.7 |
//! | `DELETE /api/auth/device-keys/{keyId}` | signed, local actor | §4.7 |
//! | `GET /.well-known/ofscp/users/{handle}/keys` | none | §4.6 |

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use re_ofscp_types::auth::RegistrationMode;
use re_ofscp_types::auth::{
    BOOTSTRAP_TOKEN_TYPE, BootstrapResponse, DeviceKeyCreated, DeviceKeyInfo,
    DeviceKeyRegistration, DeviceKeysResponse, ED25519, LoginRequest, PublicKey,
    RegistrationRequest, UserKeysResponse,
};
use re_ofscp_types::wire::KeyAlgorithm;
use re_ofscp_types::{Actor, is_valid_handle};

use super::limits::Charge;
use super::{
    BOOTSTRAP_TTL_SECS, IssueError, MAX_DEVICE_KEYS, MAX_DEVICE_NAME_CHARS, RegisterError,
    Revocation, User,
};
use crate::client::{ClientKeys, Peer, client_keys_by};
use crate::problem::Problem;
use crate::ratelimit::Limited;
use crate::secret_body::SecretBody;
use crate::signing::Authenticated;
use crate::signing::canonical::decode_public_key;
use crate::timefmt::timestamp;
use crate::{AppState, etag};

/// How long verifiers may cache a user's keys, at most (§4.7.1: SHOULD be
/// short).
pub const KEYS_CACHE_SECS: i64 = 300;

/// How long a keys document stays byte-for-byte the same. `cache_until`
/// is counted from the start of the current step rather than from the
/// request, so its strong `ETag` names the same bytes for a whole step and
/// a revalidation within it is a `304` (docs/decisions/0004). A verifier
/// may therefore cache for between `KEYS_CACHE_SECS - KEYS_CACHE_STEP_SECS`
/// and `KEYS_CACHE_SECS` seconds.
pub const KEYS_CACHE_STEP_SECS: i64 = 60;

/// The `cache_until` (unix seconds) of a keys document served at `now`:
/// [`KEYS_CACHE_SECS`] after the start of `now`'s step.
pub fn keys_cache_until(now: i64) -> i64 {
    now - now.rem_euclid(KEYS_CACHE_STEP_SECS) + KEYS_CACHE_SECS
}

/// Largest body accepted by the unauthenticated auth endpoints.
pub const AUTH_BODY_LIMIT: usize = 16 * 1024;

pub(crate) fn limited(l: Limited) -> Problem {
    Problem::too_many_requests(l.retry_after)
}

/// The budgets of the request's client (its address, and its /48 for
/// IPv6).
pub(crate) fn client_of(state: &AppState, headers: &HeaderMap, peer: &Peer) -> ClientKeys {
    client_keys_by(state.config.client_ip_header.as_deref(), headers, peer)
}

/// Charge `client` for `charge`: `429` when any budget it needs is spent.
pub(crate) fn charge_client(
    state: &AppState,
    client: &ClientKeys,
    charge: Charge,
    now: i64,
) -> Result<(), Problem> {
    state
        .accounts
        .limits
        .charge(client, charge, now)
        .map_err(limited)
}

pub(crate) fn busy() -> Problem {
    Problem::service_unavailable(super::password::BUSY_RETRY_SECS)
        .with_detail("too many sign-ins in progress; retry shortly")
}

fn password_error(e: super::PasswordError) -> Problem {
    match e {
        super::PasswordError::Busy => busy(),
        other => internal(other),
    }
}

pub(crate) fn internal(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "account operation failed");
    Problem::internal()
}

/// `POST /api/auth/register` (§4.1.1): open to anyone, by account invite,
/// or refused when registration is closed, as configured. Answers `201`
/// with a bootstrap token.
pub async fn register(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<RegistrationRequest>,
) -> Result<Response, Problem> {
    let accounts = &state.accounts;
    let now = state.verifier.now();
    let client = client_of(&state, &headers, &peer);
    charge_client(&state, &client, Charge::Auth, now)?;
    // Open mode makes an account on demand, so it is also charged to the
    // creation budgets (`limits.rs`), but only for a request that can make
    // one: the checks that need no state come first, and a creation that
    // fails after the charge is refunded. The account exists once
    // `register` returns it, so a failure to issue its token keeps the
    // charge.
    let creating = matches!(accounts.registration, RegistrationMode::Open);
    if creating {
        super::Accounts::check_request(&req).map_err(register_problem)?;
        charge_client(&state, &client, Charge::Creation, now)?;
    }
    let user = accounts.register(&req, now).await.map_err(|e| {
        if creating {
            accounts.limits.refund(&client, Charge::Creation, now);
        }
        register_problem(e)
    })?;
    let token = issue_bootstrap(accounts, &user, now)?;
    Ok((StatusCode::CREATED, Json(token)).into_response())
}

fn register_problem(e: RegisterError) -> Problem {
    match e {
        RegisterError::Closed => Problem::registration_closed(),
        RegisterError::InviteRequired => Problem::invite_required(),
        RegisterError::Invalid(e) => Problem::bad_request().with_detail(e.to_string()),
        RegisterError::HandleTaken => {
            Problem::conflict().with_detail("that handle is already registered")
        }
        RegisterError::Busy => busy(),
        RegisterError::Internal(e) => internal(e),
    }
}

/// `400` unless a device key registration's fields are acceptable: the
/// algorithm Ed25519 (the default), a base64 Ed25519 public key, and a
/// device name within [`MAX_DEVICE_NAME_CHARS`] once trimmed, which is
/// returned (§4.3; also a guest's first key, §5.6).
pub(crate) fn check_device_key<'a>(
    public_key: &str,
    algorithm: Option<&KeyAlgorithm>,
    device_name: &'a str,
) -> Result<&'a str, Problem> {
    if algorithm.map_or(ED25519, KeyAlgorithm::as_str) != ED25519 {
        return Err(Problem::bad_request().with_detail("algorithm must be Ed25519 (§4.3.3)"));
    }
    if let Err(e) = decode_public_key(public_key) {
        return Err(Problem::bad_request().with_detail(format!(
            "public_key must be a base64 Ed25519 public key ({e})"
        )));
    }
    let device_name = device_name.trim();
    if device_name.chars().count() > MAX_DEVICE_NAME_CHARS {
        return Err(Problem::bad_request().with_detail(format!(
            "device_name is limited to {MAX_DEVICE_NAME_CHARS} characters"
        )));
    }
    Ok(device_name)
}

/// A bootstrap token for `user`, bound to the credential stamp read with
/// the password hash that was just verified (docs/decisions/0033).
fn issue_bootstrap(
    accounts: &super::Accounts,
    user: &User,
    now: i64,
) -> Result<BootstrapResponse, Problem> {
    let issued = accounts
        .tokens
        .issue(&user.handle, &user.credential_stamp, now);
    let token = issued.map_err(|e| match e {
        IssueError::Full => Problem::service_unavailable(BOOTSTRAP_TTL_SECS.unsigned_abs()),
        IssueError::Random(e) => internal(e),
    })?;
    Ok(BootstrapResponse {
        bootstrap_token: token,
        token_type: BOOTSTRAP_TOKEN_TYPE.to_owned(),
        expires_in: BOOTSTRAP_TTL_SECS.unsigned_abs(),
    })
}

/// `POST /api/auth/login` (§4.1.2).
pub async fn login(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<LoginRequest>,
) -> Result<Json<BootstrapResponse>, Problem> {
    let accounts = &state.accounts;
    let now = state.verifier.now();
    charge_client(
        &state,
        &client_of(&state, &headers, &peer),
        Charge::Auth,
        now,
    )?;
    // An invalid handle cannot exist: it is answered exactly like an
    // unknown one (same work, same body) but not tracked for lockout, which
    // also keeps arbitrary strings out of the lockout table.
    let valid = is_valid_handle(&req.handle);
    if valid {
        // Counted as a failure before the password is checked, so concurrent
        // guesses cannot all get in ahead of the first recorded failure.
        accounts
            .login_backoff
            .attempt(&req.handle, now)
            .map_err(limited)?;
    }
    // A fault before the password is decided must not count against the
    // account (a flood that saturates hashing would otherwise lock real
    // users out): take the attempt back.
    let undecided = |p: Problem| {
        if valid {
            accounts.login_backoff.refund(&req.handle);
        }
        p
    };
    let user = if valid {
        accounts
            .store
            .find_user(&req.handle)
            .await
            .map_err(|e| undecided(internal(e)))?
    } else {
        None
    };
    // A guest has no password (§4.8): it is answered exactly like an
    // unknown handle, down the same dummy-hash path.
    let active = user.filter(|u| u.is_active() && !u.is_guest());
    let ok = accounts
        .passwords
        .verify(
            &req.password,
            active.as_ref().map(|u| u.password_hash.as_str()),
        )
        .await
        .map_err(|e| undecided(password_error(e)))?;
    let Some(user) = active.filter(|_| ok) else {
        return Err(Problem::unauthorized().with_detail("invalid handle or password"));
    };
    accounts.login_backoff.succeed(&user.handle);
    // Keys a password reset killed but did not get to mark revoked
    // (docs/decisions/0033) are marked now. They verify nowhere already,
    // so a failure here costs nothing but the tidy-up. Finding any means
    // the reset's in-process revocation did not run here (it ran in
    // another process, or this one stopped): run it now, which closes a
    // connection on such a key at once rather than at its lease's end.
    match accounts.store.revoke_stale_keys(&user.handle, now).await {
        Ok(marked) => {
            if !marked.is_empty() {
                accounts.keys.invalidate(&user.handle);
            }
            for key_id in marked {
                accounts.announce(Revocation {
                    handle: user.handle.clone(),
                    key_id: Some(key_id),
                });
            }
        }
        Err(e) => tracing::warn!(error = %e, "marking keys killed by a password reset failed"),
    }
    Ok(Json(issue_bootstrap(accounts, &user, now)?))
}

/// The bootstrap token from `Authorization: Bearer …`.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(v), None) = (values.next(), values.next()) else {
        return None;
    };
    let v = v.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// `POST /api/auth/device-keys` (§4.3.1), authorized by a bootstrap token.
pub async fn register_device_key(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    SecretBody(req): SecretBody<DeviceKeyRegistration>,
) -> Result<Response, Problem> {
    let accounts = &state.accounts;
    let now = state.verifier.now();
    charge_client(
        &state,
        &client_of(&state, &headers, &peer),
        Charge::Auth,
        now,
    )?;
    let unauthorized =
        || Problem::unauthorized().with_detail("a valid bootstrap token is required");
    let token = bearer(&headers).ok_or_else(unauthorized)?;
    let bound = accounts.tokens.peek(token, now).ok_or_else(unauthorized)?;
    let handle = bound.handle.clone();

    // Validate the request before the token is consumed (it is consumed only
    // by a successful registration, §4.2).
    let device_name = check_device_key(&req.public_key, req.algorithm.as_ref(), &req.device_name)?;

    let _serial = accounts.key_registration.lock().await;
    let user = accounts
        .store
        .find_user(&handle)
        .await
        .map_err(internal)?
        .filter(|u| u.is_active())
        .ok_or_else(unauthorized)?;
    // Issued under a password since reset: refused exactly like an unknown
    // token (§4.1.3). The key below is written with this same stamp, so a
    // reset landing after this check still kills it (docs/decisions/0033).
    if user.credential_stamp != bound.stamp {
        return Err(unauthorized());
    }
    if accounts
        .store
        .active_keys(&user)
        .await
        .map_err(internal)?
        .len()
        >= MAX_DEVICE_KEYS
    {
        return Err(Problem::conflict().with_detail(format!(
            "an account may hold at most {MAX_DEVICE_KEYS} active device keys; revoke one first"
        )));
    }
    // Still outstanding? (Registration is serialized, so nothing else can
    // consume it between this check and the consume below.)
    if accounts.tokens.peek(token, now).as_ref() != Some(&bound) {
        return Err(unauthorized());
    }
    let key = accounts
        .store
        .add_device_key(&user, &req.public_key, ED25519, device_name, now)
        .await
        .map_err(internal)?;
    if !accounts.tokens.consume(token, &handle, now) {
        // Revoked meanwhile (the account was disabled): undo. The account
        // is disabled, so a key left behind would not verify, but it must
        // not linger as active: say so loudly.
        if let Err(e) = accounts.store.revoke_key(&handle, &key.key_id, now).await {
            tracing::error!(
                error = %e,
                handle = %handle,
                key_id = %key.key_id,
                "could not revoke a key registered while its account was being disabled"
            );
        }
        return Err(unauthorized());
    }
    Ok((
        StatusCode::CREATED,
        Json(DeviceKeyCreated {
            key_id: key.key_id,
            created_at: key.created_at,
        }),
    )
        .into_response())
}

/// `GET /api/auth/device-keys` (§4.7): the caller's active keys.
pub async fn list_device_keys(
    State(state): State<AppState>,
    auth: Authenticated,
) -> Result<Json<DeviceKeysResponse>, Problem> {
    let actor = auth.local_actor(&state.accounts.domain)?;
    let store = &state.accounts.store;
    let user = store.find_user(actor.handle()).await.map_err(internal)?;
    let keys = match user {
        Some(user) => store.active_keys(&user).await.map_err(internal)?,
        None => Vec::new(),
    };
    let keys = keys
        .into_iter()
        .map(|k| DeviceKeyInfo {
            key_id: k.key_id,
            algorithm: KeyAlgorithm::from(k.algorithm.as_str()),
            public_key: k.public_key,
            device_name: k.device_name,
            created_at: k.created_at,
        })
        .collect();
    Ok(Json(DeviceKeysResponse { keys }))
}

/// `DELETE /api/auth/device-keys/{keyId}` (§4.7): revoke one of the
/// caller's keys, including the one signing this request.
pub async fn revoke_device_key(
    State(state): State<AppState>,
    auth: Authenticated,
    Path(key_id): Path<String>,
) -> Result<StatusCode, Problem> {
    let accounts = &state.accounts;
    let actor = auth.local_actor(&accounts.domain)?;
    let now = state.verifier.now();
    if !accounts
        .store
        .revoke_key(actor.handle(), &key_id, now)
        .await
        .map_err(internal)?
    {
        return Err(Problem::not_found().with_detail("no active key with that id belongs to you"));
    }
    accounts.keys.invalidate(actor.handle());
    accounts.announce(Revocation {
        handle: actor.handle().to_owned(),
        key_id: Some(key_id),
    });
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /.well-known/ofscp/users/{handle}/keys` (§4.6).
///
/// A handle without an active account (unknown or disabled) gets `200` with
/// no keys rather than `404`, so this public, unthrottled endpoint does not
/// enumerate accounts (§4.1.2's spirit; Forumall answers the same way). An
/// invalid handle can never be an account and gets `404`.
///
/// The document carries a strong `ETag`, and a request whose
/// `If-None-Match` names it gets `304` (§3.4 exposes the header).
pub async fn user_keys(
    State(state): State<AppState>,
    Path(handle): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem> {
    let accounts = &state.accounts;
    if !is_valid_handle(&handle) {
        return Err(Problem::not_found().with_detail("not a valid handle"));
    }
    let active = accounts
        .store
        .find_user(&handle)
        .await
        .map_err(internal)?
        .filter(|u| u.is_active());
    let keys = if let Some(user) = active {
        accounts
            .store
            .active_keys(&user)
            .await
            .map_err(internal)?
            .into_iter()
            .map(|k| PublicKey {
                key_id: k.key_id,
                algorithm: KeyAlgorithm::from(k.algorithm.as_str()),
                public_key: k.public_key,
                created_at: k.created_at,
            })
            .collect()
    } else {
        Vec::new()
    };
    let now = state.verifier.now();
    let cache_until = keys_cache_until(now);
    let body = UserKeysResponse {
        actor: Actor::new(&handle, accounts.domain.clone()).map_err(internal)?,
        keys,
        cache_until: timestamp(cache_until),
    };
    let bytes = serde_json::to_vec(&body).map_err(internal)?;
    let tag = etag::strong(&bytes).map_err(internal)?;
    // HTTP caches keep it no longer than `cache_until` either (§4.6).
    let cache_control = HeaderValue::from_str(&format!(
        "public, max-age={}",
        cache_until.saturating_sub(now)
    ))
    .map_err(internal)?;
    Ok(etag::json_response(
        &headers,
        cache_control,
        tag,
        bytes.into(),
    ))
}
