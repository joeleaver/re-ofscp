//! Scaffold-level checks: the deployed schema parses, health answers, and
//! jkbase sends every web page path to the app and the calls forwarding
//! unit's UDP port to where it binds.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use re_ofscp_server::replay::NoLedger;
use re_ofscp_server::{AppState, Config, router};
use re_ofscp_types::Health;
use tower::ServiceExt;

#[test]
fn schema_rhype_parses() {
    let src = include_str!("../../../schema.rhype");
    rhypedb_schema::parser::parse_schema(src).expect("schema.rhype must parse");
}

/// The app with no database behind it.
fn app() -> axum::Router {
    let config = Config::from_lookup(|k| match k {
        "DOMAIN" => Some("test.example".into()),
        // Any valid seed (bytes 32..64).
        "PROVIDER_SIGNING_KEY" => Some("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=".into()),
        // Nothing listens here, so the database probe must fail fast.
        "RHYPEDB_ADDR" => Some("127.0.0.1:9".into()),
        _ => None,
    })
    .unwrap();
    router(
        AppState::builder(config)
            .ledger(Arc::new(NoLedger))
            .build()
            .unwrap(),
    )
}

#[tokio::test]
async fn health_reports_degraded_without_a_database() {
    let res = app()
        .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let health: Health = serde_json::from_slice(&body).unwrap();
    assert_eq!(health.domain, "test.example");
    assert_eq!(health.status, "degraded");
    assert!(!health.database);
}

/// The `[routes]` entry jkbase picks for `path`, as its agent does
/// (jkbase-agent `main.rs`): every key is a prefix once a trailing `*` is
/// dropped, and the longest matching prefix wins.
fn route_for<'a>(routes: &'a toml::Table, path: &str) -> Option<&'a toml::Value> {
    routes
        .iter()
        .filter(|(key, _)| path.starts_with(key.trim_end_matches('*')))
        .max_by_key(|(key, _)| key.trim_end_matches('*').len())
        .map(|(_, route)| route)
}

fn routes() -> toml::Table {
    let manifest: toml::Table = include_str!("../../../jkbase.toml")
        .parse()
        .expect("jkbase.toml must parse");
    manifest["routes"]
        .as_table()
        .expect("[routes] is a table")
        .clone()
}

/// jkbase forwards `[l4.sfu]` to `127.0.0.1:guest_port` over UDP, which
/// must be where the forwarding unit binds by default (0028,
/// *Infrastructure*).
#[test]
fn jkbase_forwards_the_sfu_port_to_where_the_unit_binds() {
    let manifest: toml::Table = include_str!("../../../jkbase.toml")
        .parse()
        .expect("jkbase.toml must parse");
    let sfu = &manifest["l4"]["sfu"];
    assert_eq!(sfu["proto"].as_str(), Some("udp"));
    let guest_port = sfu["guest_port"].as_integer().expect("guest_port");
    assert_eq!(
        guest_port,
        i64::from(re_ofscp_server::calls::config::DEFAULT_SFU_GUEST_PORT)
    );
    let idle = sfu["idle_timeout"].as_integer().expect("idle_timeout");
    assert!((15..=600).contains(&idle), "jkbase's bounds: {idle}");
}

fn to_app(route: &toml::Value) -> bool {
    route.get("service").and_then(toml::Value::as_str) == Some("server")
        && route.get("name").and_then(toml::Value::as_str) == Some("app")
}

/// jkbase answers any path no `[routes]` entry covers with its own 404, so a
/// page the app serves but jkbase.toml leaves out is unreachable in
/// production. Every path `web::paths()` lists must be routed to the app, and
/// the app must answer it.
#[tokio::test]
async fn jkbase_routes_every_web_page_path_to_the_app() {
    let routes = routes();
    let paths = re_ofscp_server::web::paths();
    assert!(!paths.is_empty());
    for path in paths {
        assert!(
            route_for(&routes, &path).is_some_and(to_app),
            "jkbase.toml [routes] does not send {path} to the app: add a route"
        );
        let res = app()
            .oneshot(Request::get(&path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "the app serves {path}");
    }
}

#[test]
fn route_for_picks_the_longest_prefix() {
    let routes: toml::Table = r#"
        "/api/*" = { service = "server", name = "app" }
        "/api/x/*" = { service = "server", name = "other" }
        "/*" = { service = "site", name = "web" }
    "#
    .parse()
    .unwrap();
    assert!(route_for(&routes, "/api/health").is_some_and(to_app));
    assert!(!route_for(&routes, "/api/x/y").is_some_and(to_app));
    assert!(!route_for(&routes, "/register").is_some_and(to_app));
    assert!(route_for(&toml::Table::new(), "/register").is_none());
}
