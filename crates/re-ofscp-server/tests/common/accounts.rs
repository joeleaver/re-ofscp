//! A provider over a real rhypedb-server, and requests against its account
//! endpoints (tests/accounts.rs, tests/registration.rs).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::SigningKey;
use re_ofscp_server::mail::MailSender;
use re_ofscp_server::media::poster::ProcessPoster;
use re_ofscp_server::media::store::ObjectStore;
use re_ofscp_server::outbound::OutboundClient;
use re_ofscp_server::outbound::service::ServiceClient;
use re_ofscp_server::privacy::{GroupMemberships, Liveness};
use re_ofscp_server::push::Pace;
use re_ofscp_server::push::queue::Limits;
use re_ofscp_server::signing::{KeyResolver, StaticKeys};
use re_ofscp_server::ws::WsConfig;
use re_ofscp_server::{AppState, Config, router};
use re_ofscp_types::Authority;
use serde_json::{Value, json};

use super::harness::{SIGNED_AT, SettableClock, send};
use super::proxy::Proxy;
use super::rhypedb::RhypeServer;

/// "Now" for every test: the store began well before, so no warm-up.
pub const NOW: &str = "2026-01-01T12:00:00Z";

/// A running provider and its database.
pub struct Env {
    /// Its database server.
    pub server: RhypeServer,
    /// The provider's state.
    pub state: AppState,
    /// Its router.
    pub app: Router,
    /// Its clock (starts at [`SIGNED_AT`]).
    pub clock: Arc<SettableClock>,
    /// What the provider reaches its database through, with
    /// [`EnvOptions::db_proxy`].
    pub proxy: Option<Proxy>,
}

/// How to build an [`Env`].
#[derive(Default)]
pub struct EnvOptions {
    /// The database's schema, if not the repository's.
    pub schema: Option<PathBuf>,
    /// Resolver for remote signers.
    pub remote: Option<StaticKeys>,
    /// `REGISTRATION`, when set.
    pub registration: Option<&'static str>,
    /// Leave `ADMIN_SECRET_KEY` unset (the admin API is then off).
    pub no_admin: bool,
    /// Group memberships for the visibility policy.
    pub groups: Option<Arc<dyn GroupMemberships>>,
    /// Connection liveness for presence.
    pub liveness: Option<Arc<dyn Liveness>>,
    /// Leave the federation policy unloaded (as before startup loads it).
    pub no_federation: bool,
    /// The group-list change backlog (`AppStateBuilder::group_list_backlog`).
    pub group_list_backlog: Option<usize>,
    /// The group-change rates (`AppStateBuilder::group_edit_rates`).
    pub group_edit_rates: Option<re_ofscp_server::groups::edit_rate::EditRates>,
    /// `VAPID_PRIVATE_KEY`, when set (Web Push is off otherwise).
    pub vapid: Option<&'static str>,
    /// The client outbound requests go through.
    pub outbound: Option<Arc<OutboundClient>>,
    /// The bounds of Web Push (`AppStateBuilder::push_bounds`).
    pub push_bounds: Option<(Pace, Limits)>,
    /// `AppStateBuilder::push_allow_hosts`.
    pub push_allow_hosts: Vec<Authority>,
    /// The WebSocket timings and limits, if not the defaults.
    pub ws_config: Option<WsConfig>,
    /// `AppStateBuilder::media_store` (media is off without one).
    pub media_store: Option<Arc<dyn ObjectStore>>,
    /// The poster-frame decoder, if not the server binary as a worker.
    pub poster: Option<ProcessPoster>,
    /// More configuration variables.
    pub vars: Vec<(&'static str, String)>,
    /// `SHARE_KNOWN_PROVIDERS=true`.
    pub share_known_providers: bool,
    /// Switch calls on and configure a coturn ICE provider, so the provider
    /// hosts calls (§9.1).
    pub calls: bool,
    /// `AppStateBuilder::cloudflare_client`: where a Cloudflare ICE provider
    /// (named in [`EnvOptions::vars`]) mints.
    pub cloudflare_client: Option<ServiceClient>,
    /// The call suspend grace (`AppStateBuilder::call_grace`).
    pub call_grace: Option<Duration>,
    /// How long a direct call rings (`AppStateBuilder::call_ring`).
    pub call_ring: Option<Duration>,
    /// The recovery mail sender (recovery is off without one).
    pub mail: Option<Arc<dyn MailSender>>,
    /// Resolves every signing key (`AppStateBuilder::keys`).
    pub keys: Option<Arc<dyn KeyResolver>>,
    /// Run the forwarding unit on this UDP address, so channel calls are
    /// `sfu` (`AppStateBuilder::sfu_topology`).
    pub sfu: Option<std::net::SocketAddr>,
    /// Reach the database through a [`Proxy`] ([`Env::proxy`]), so the
    /// test can make queries fail.
    pub db_proxy: bool,
}

/// `CALLS_TURN_COTURN_SECRET` when [`EnvOptions::calls`] is set.
pub const COTURN_SECRET: &str = "coturn-shared-secret-for-tests";
/// `CALLS_TURN_COTURN_URLS` when [`EnvOptions::calls`] is set.
pub const COTURN_URLS: &str = "turn:turn.providera.com:3478?transport=udp";

/// `ADMIN_SETUP_TOKEN` in tests.
pub const SETUP_TOKEN: &str = "setup-token-for-tests-0123456789abcdef";

/// `ADMIN_SECRET_KEY` in tests (bytes 0..32).
const ADMIN_SECRET_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn config(
    server: &RhypeServer,
    registration: Option<&'static str>,
    admin: bool,
    vapid: Option<&'static str>,
    vars: &[(&'static str, String)],
    share_known_providers: bool,
    calls: bool,
) -> Config {
    let addr = server.tcp_addr();
    let vars = vars.to_vec();
    Config::from_lookup(move |k| {
        if let Some((_, x)) = vars.iter().find(|(v, _)| *v == k) {
            return Some(x.clone());
        }
        match k {
            "CALLS_ENABLED" if calls => Some("true".into()),
            "CALLS_TURN_COTURN_SECRET" if calls => Some(COTURN_SECRET.into()),
            "CALLS_TURN_COTURN_URLS" if calls => Some(COTURN_URLS.into()),
            "SHARE_KNOWN_PROVIDERS" if share_known_providers => Some("true".into()),
            "DOMAIN" => Some("providera.com".into()),
            "PROVIDER_SIGNING_KEY" => Some(super::PROVIDER_SIGNING_KEY.into()),
            "RHYPEDB_ADDR" => Some(addr.clone()),
            // Tests choose their own source address per request.
            "CLIENT_IP_HEADER" => Some("x-test-ip".into()),
            "VAPID_PRIVATE_KEY" => vapid.map(str::to_owned),
            "REGISTRATION" => registration.map(str::to_owned),
            "ADMIN_SECRET_KEY" if admin => Some(ADMIN_SECRET_KEY.into()),
            "ADMIN_SETUP_TOKEN" => Some(SETUP_TOKEN.into()),
            // The console on the provider's own host, unless a test names
            // one of its own (tests/hosts.rs).
            "ADMIN_BASE_URL" => Some("https://providera.com".into()),
            _ => None,
        }
    })
    .unwrap()
}

/// A provider for `providera.com`, past its replay warm-up.
pub async fn env_with(opts: EnvOptions) -> Env {
    let server = opts
        .schema
        .map_or_else(RhypeServer::start, RhypeServer::start_with);
    let clock = SettableClock::at(SIGNED_AT - time::Duration::seconds(400));
    let proxy = if opts.db_proxy {
        Some(Proxy::new(&server.tcp_addr()).await)
    } else {
        None
    };
    let mut vars = opts.vars;
    if let Some(p) = &proxy {
        vars.push(("RHYPEDB_ADDR", p.addr().to_owned()));
    }
    let config = config(
        &server,
        opts.registration,
        !opts.no_admin,
        opts.vapid,
        &vars,
        opts.share_known_providers,
        opts.calls,
    );
    let mut b = AppState::builder(config).clock(clock.clone());
    if let Some(store) = opts.media_store {
        // Poster frames come from the server binary run as a worker, as
        // in production; this test's own executable is not that binary.
        let poster = opts
            .poster
            .unwrap_or_else(|| ProcessPoster::new(env!("CARGO_BIN_EXE_re-ofscp")));
        b = b.media_store(store).poster_decoder(Some(Arc::new(poster)));
    }
    if let Some(o) = opts.outbound {
        b = b.outbound(o);
    }
    if let Some((pace, limits)) = opts.push_bounds {
        b = b.push_bounds(pace, limits);
    }
    b = b.push_allow_hosts(opts.push_allow_hosts);
    if let Some(r) = opts.remote {
        b = b.remote_keys(Arc::new(r));
    }
    if let Some(k) = opts.keys {
        b = b.keys(k);
    }
    if let Some(g) = opts.groups {
        b = b.group_memberships(g);
    }
    if let Some(l) = opts.liveness {
        b = b.liveness(l);
    }
    if let Some(n) = opts.group_list_backlog {
        b = b.group_list_backlog(n);
    }
    if let Some(rates) = opts.group_edit_rates {
        b = b.group_edit_rates(rates);
    }
    if let Some(grace) = opts.call_grace {
        b = b.call_grace(grace);
    }
    if let Some(ring) = opts.call_ring {
        b = b.call_ring(ring);
    }
    if let Some(client) = opts.cloudflare_client {
        b = b.cloudflare_client(client);
    }
    if let Some(m) = opts.mail {
        b = b.mail_sender(m);
    }
    if let Some(c) = opts.ws_config {
        b = b.ws_config(c);
    }
    if let Some(bind) = opts.sfu {
        b = b.sfu_topology(bind);
    }
    let state = b.build().unwrap();
    state.restore_replay().await.unwrap();
    // As `main` does before admitting `sfu` receivers (0028, *Monthly
    // quota*).
    if let Some(calls) = &state.calls {
        calls.restore_meter().await.unwrap();
    }
    if !opts.no_federation {
        state.load_federation().await.unwrap();
    }
    clock.set(SIGNED_AT);
    let app = router(state.clone());
    Env {
        server,
        state,
        app,
        clock,
        proxy,
    }
}

/// A second provider process over `env`'s database (as after a restart),
/// with its federation policy loaded from it.
pub async fn restarted(env: &Env) -> AppState {
    restarted_with(env, None, None, Vec::new()).await
}

/// [`restarted`], storing media in `store` (the first process's).
pub async fn restarted_with_media(env: &Env, store: Arc<dyn ObjectStore>) -> AppState {
    let state = AppState::builder(config(&env.server, None, true, None, &[], false, false))
        .media_store(store)
        .clock(env.clock.clone())
        .build()
        .unwrap();
    state.load_federation().await.unwrap();
    state
}

/// A second provider process over `env`'s database hosting calls with
/// `vars` and the forwarding unit on a fresh loopback port, its egress
/// meter restored (as after a restart; 0028, *Monthly quota*).
pub async fn restarted_with_sfu(env: &Env, vars: &[(&'static str, String)]) -> AppState {
    let state = AppState::builder(config(&env.server, None, true, None, vars, false, true))
        .clock(env.clock.clone())
        .sfu_topology(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .build()
        .unwrap();
    if let Some(calls) = &state.calls {
        calls.restore_meter().await.unwrap();
    }
    state.load_federation().await.unwrap();
    state
}

/// [`restarted`] with these `VAPID_PRIVATE_KEY` and outbound client, which
/// Web Push may reach `push_hosts` with.
pub async fn restarted_with(
    env: &Env,
    vapid: Option<&'static str>,
    outbound: Option<Arc<OutboundClient>>,
    push_hosts: Vec<Authority>,
) -> AppState {
    let mut b = AppState::builder(config(&env.server, None, true, vapid, &[], false, false));
    if let Some(o) = outbound {
        b = b.outbound(o);
    }
    let state = b
        .push_allow_hosts(push_hosts)
        .clock(env.clock.clone())
        .build()
        .unwrap();
    state.load_federation().await.unwrap();
    state
}

/// [`env_with`] the defaults.
pub async fn env() -> Env {
    env_with(EnvOptions::default()).await
}

/// Create an account directly (as the admin API will).
pub async fn create(env: &Env, handle: &str, password: &str) {
    env.state
        .accounts
        .create_account(handle, "Some Name", password, SIGNED_AT.unix_timestamp())
        .await
        .unwrap();
}

/// A JSON POST from client address `ip`.
pub fn post_json(path: &str, body: Value, ip: &str) -> Request<Body> {
    Request::post(path)
        .header("host", "providera.com")
        .header("content-type", "application/json")
        .header("x-test-ip", ip)
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// `POST /api/auth/login`: status, body, `Retry-After`.
pub async fn login(
    env: &Env,
    handle: &str,
    password: &str,
    ip: &str,
) -> (StatusCode, Value, Option<String>) {
    let (s, j, _, r) = send(
        &env.app,
        post_json(
            "/api/auth/login",
            json!({"handle": handle, "password": password}),
            ip,
        ),
    )
    .await;
    (s, j, r)
}

/// `POST /api/auth/device-keys` with bootstrap `token`.
pub async fn register_key(
    env: &Env,
    token: &str,
    key: &SigningKey,
    ip: &str,
) -> (StatusCode, Value) {
    let body = json!({
        "public_key": B64.encode(key.verifying_key().to_bytes()),
        "algorithm": "Ed25519",
        "device_name": "Firefox on Linux",
    });
    let mut req = post_json("/api/auth/device-keys", body, ip);
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let (s, j, _, _) = send(&env.app, req).await;
    (s, j)
}

/// An unsigned GET.
pub fn get(path: &str) -> Request<Body> {
    Request::get(path)
        .header("host", "providera.com")
        .body(Body::empty())
        .unwrap()
}
