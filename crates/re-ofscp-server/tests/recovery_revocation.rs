//! A password reset revokes every older device key wherever it is held,
//! however the confirm request ends (spec §4.1.3; docs/decisions/0033):
//! the key cache and live WebSocket connections of the process that ran
//! the confirm, at once, even when its client went away or the write's
//! answer was lost after it landed; and those of a process that never
//! heard of the reset, within `LOCAL_KEY_TTL_SECS`.
//!
//! The confirm runs in a second provider process over the same database,
//! reached through a proxy that holds the reset's write, so each failure
//! point is forced rather than raced.

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::accounts::*;
use common::gated::Gated;
use common::harness::*;
use common::recovery::*;
use common::ws::{Client, serve};
use ed25519_dalek::SigningKey;
use re_ofscp_server::accounts::keys::LOCAL_KEY_TTL_SECS;
use re_ofscp_server::signing::Clock as _;
use re_ofscp_server::timefmt::rfc3339;
use re_ofscp_server::{AppState, router};
use serde_json::json;

const NEW_PASSWORD: &str = "a brand new passphrase";
/// The reset's write (`AccountStore::set_password`), as the proxy sees it.
const RESET_WRITE: &str = ").update({ password_hash: ";

/// Alice, with one device key registered on `env`'s provider: the key and
/// its id.
async fn alice_with_a_key(env: &Env) -> (SigningKey, String) {
    let boot = register(env, "alice", Some("alice@mail.example"), "10.30.0.1").await;
    let device = new_key();
    let (s, j) = register_key(env, &boot, &device, "10.30.0.1").await;
    assert_eq!(s, StatusCode::CREATED, "{j}");
    (device, j["key_id"].as_str().unwrap().to_owned())
}

/// `GET /api/auth/device-keys` on `app`, signed now by `key` as alice.
async fn list_as_alice(env: &Env, app: &Router, key: &SigningKey, key_id: &str) -> StatusCode {
    let at = rfc3339(env.clock.now().unix_timestamp());
    let req = signed(
        key,
        "alice@providera.com",
        key_id,
        "GET",
        "/api/auth/device-keys",
        "",
        &at,
    );
    send(app, req).await.0
}

/// A WebSocket connection to `app`, authenticated now with alice's key.
async fn connect(env: &Env, app: &Router, key: &SigningKey, key_id: &str) -> Client {
    let mut c = Client::connect(serve(app.clone()).await, "10.30.0.2").await;
    let now = env.clock.now().unix_timestamp();
    c.authenticate("alice@providera.com", key_id, key, now)
        .await;
    c
}

/// A second provider process over `env`'s database, reached at `addr`, on
/// `env`'s clock, past its replay warm-up: its state and router.
async fn second_provider(env: &Env, addr: &str) -> (AppState, Router) {
    let now = env.clock.now();
    env.clock.set(now - time::Duration::seconds(400));
    let mut config = (*env.state.config).clone();
    config.rhypedb_addr = addr.to_owned();
    let state = AppState::builder(config)
        .clock(env.clock.clone())
        .build()
        .unwrap();
    state.restore_replay().await.unwrap();
    state.load_federation().await.unwrap();
    env.clock.set(now);
    (state.clone(), router(state))
}

/// What the tests share: alice's old key, cached by and connected to a
/// second provider whose reset write the proxy will hold, and a confirm
/// of an admin-issued token running there.
struct Scene {
    env: Env,
    gated: Gated,
    app: Router,
    key: SigningKey,
    key_id: String,
    socket: Client,
    confirm: tokio::task::JoinHandle<StatusCode>,
}

impl Scene {
    async fn new() -> Self {
        let (env, _) = mail_env().await;
        let (key, key_id) = alice_with_a_key(&env).await;
        let gated = Gated::new(&env, RESET_WRITE).await;
        let (_, app) = second_provider(&env, gated.addr()).await;
        assert_eq!(
            list_as_alice(&env, &app, &key, &key_id).await,
            StatusCode::OK
        );
        let socket = connect(&env, &app, &key, &key_id).await;
        let now = env.clock.now().unix_timestamp();
        let issued = env
            .state
            .recovery
            .issue_for_admin("alice", "root", now)
            .await
            .unwrap();
        let body = json!({"token": issued.token, "newPassword": NEW_PASSWORD});
        let req = post_json("/api/auth/recover/confirm", body, "10.30.9.9");
        let to = app.clone();
        let confirm = tokio::spawn(async move { send(&to, req).await.0 });
        Self {
            env,
            gated,
            app,
            key,
            key_id,
            socket,
            confirm,
        }
    }

    /// The old key no longer verifies there (no clock moved), and is
    /// published nowhere.
    async fn assert_revoked_at_once(mut self) {
        assert_eq!(self.socket.closed().await.0, 4003, "closed: revoked");
        let status = list_as_alice(&self.env, &self.app, &self.key, &self.key_id).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "the cached key is gone");
        let (s, keys, _, _) = send(&self.app, get("/.well-known/ofscp/users/alice/keys")).await;
        assert_eq!(s, StatusCode::OK, "{keys}");
        assert_eq!(keys["keys"].as_array().unwrap().len(), 0);
    }
}

/// The client goes away while the reset's write is on its way: the
/// request is dropped, the write lands, and the revocation still runs.
#[tokio::test]
async fn a_confirm_dropped_as_its_write_lands_still_revokes() {
    let mut s = Scene::new().await;
    let held = s.gated.held().await;
    assert!(held.text().contains(RESET_WRITE));
    s.confirm.abort();
    assert!((&mut s.confirm).await.unwrap_err().is_cancelled());
    s.gated.hold(None);
    // The write reaches the database after its request is gone.
    drop(held);
    s.assert_revoked_at_once().await;
}

/// The write lands but its answer is lost: the confirm answers an error,
/// and the revocation still runs, since the error proves nothing.
#[tokio::test]
async fn a_confirm_whose_write_answer_is_lost_still_revokes() {
    let mut s = Scene::new().await;
    let held = s.gated.held().await;
    s.gated.hold(None);
    held.lose_answer();
    let status = (&mut s.confirm).await.unwrap();
    assert!(status.is_server_error(), "{status}");
    assert!(s.gated.none_held(), "sent once");
    s.assert_revoked_at_once().await;
}

/// A process that never hears of the reset (another node; the confirm's
/// process died after its write): its cached key and its connection on
/// the old key stop being relied on within `LOCAL_KEY_TTL_SECS` of the
/// reads that found the key, with no announcement.
#[tokio::test]
async fn a_process_that_misses_the_reset_drops_the_old_key_within_its_ttl() {
    let (env, _) = mail_env().await;
    let (key, key_id) = alice_with_a_key(&env).await;
    assert_eq!(
        list_as_alice(&env, &env.app, &key, &key_id).await,
        StatusCode::OK
    );
    let mut socket = connect(&env, &env.app, &key, &key_id).await;

    // Only the commit point, as another process makes it: nothing in this
    // one is invalidated or told.
    let accounts = &env.state.accounts;
    let phc = accounts.passwords.hash(NEW_PASSWORD).await.unwrap();
    assert!(accounts.store.set_password("alice", &phc).await.unwrap());
    assert!(
        socket
            .silent_for(std::time::Duration::from_millis(200))
            .await,
        "nothing announced here"
    );

    // Halfway, the connection re-confirms its key, finds it gone, and
    // closes as revoked.
    let start = env.clock.now();
    env.clock
        .set(start + time::Duration::seconds(LOCAL_KEY_TTL_SECS / 2));
    assert_eq!(socket.closed().await.0, 4003);

    // At the TTL, the cache entry is spent: the store is read again.
    env.clock
        .set(start + time::Duration::seconds(LOCAL_KEY_TTL_SECS));
    let status = list_as_alice(&env, &env.app, &key, &key_id).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
