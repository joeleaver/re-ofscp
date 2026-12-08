//! Each host's surfaces (src/hosts.rs, docs/decisions/0029 *Hosts*): the
//! console host serves the admin API only, the attachment host attachments
//! only, and `DOMAIN` the OFSCP API, moving the old console path.

mod common;

use axum::body::Body;
use axum::http::header::{COOKIE, HOST, LOCATION, ORIGIN, SET_COOKIE};
use axum::http::{HeaderValue, Method, Request, StatusCode};
use common::accounts::{Env, SETUP_TOKEN};
use common::admin::{self, Res};
use common::media::{fetch, media_env};
use serde_json::json;

const DOMAIN: &str = "providera.com";
const CONSOLE: &str = "admin.providera.com";
const FILES: &str = "files.providera.com";

async fn three_hosts() -> Env {
    let (env, _) = media_env(&[
        ("ADMIN_BASE_URL", "https://admin.providera.com"),
        ("MEDIA_BASE_URL", "https://files.providera.com"),
    ])
    .await;
    env
}

/// `req` sent to `host`, from the page at `origin` if given.
fn to(host: &str, origin: Option<&str>, mut req: Request<Body>) -> Request<Body> {
    let h = req.headers_mut();
    h.insert(HOST, HeaderValue::from_str(host).unwrap());
    if let Some(o) = origin {
        h.insert(ORIGIN, HeaderValue::from_str(o).unwrap());
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    }
    req
}

fn get(path: &str) -> Request<Body> {
    Request::builder().uri(path).body(Body::empty()).unwrap()
}

fn setup_request() -> Request<Body> {
    let body =
        json!({"setupToken": SETUP_TOKEN, "username": "root", "password": "owner password 1"});
    admin::request(Method::POST, "/api/admin/setup", Some(body), None)
}

fn login_request() -> Request<Body> {
    let body = json!({"username": "root", "password": "owner password 1"});
    admin::request(Method::POST, "/api/admin/login", Some(body), None)
}

async fn status(env: &Env, req: Request<Body>) -> StatusCode {
    fetch(env, req).await.0
}

#[tokio::test]
async fn the_console_host_serves_the_admin_api_and_nothing_else() {
    let env = three_hosts().await;
    let console = Some("https://admin.providera.com");
    let res = admin::send(&env, to(CONSOLE, console, setup_request())).await;
    assert!(res.status.is_success(), "{}: {}", res.status, res.json);
    let res: Res = admin::send(&env, to(CONSOLE, console, login_request())).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    // A host-only cookie for the whole console host (`__Host-`).
    let set_cookie = res.headers[SET_COOKIE].to_str().unwrap().to_owned();
    assert!(
        set_cookie.starts_with("__Host-re-ofscp-admin="),
        "{set_cookie}"
    );
    assert!(set_cookie.contains("; Path=/;"), "{set_cookie}");
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "{set_cookie}"
    );
    let cookie = format!("{}={}", admin::COOKIE, res.cookie().unwrap());
    let session = |host: &str| {
        let mut req = to(host, None, get("/api/admin/session"));
        req.headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&cookie).unwrap());
        req
    };
    assert_eq!(status(&env, session(CONSOLE)).await, StatusCode::OK);
    // The admin API is on the console host alone.
    assert_eq!(status(&env, session(DOMAIN)).await, StatusCode::NOT_FOUND);
    assert_eq!(status(&env, session(FILES)).await, StatusCode::NOT_FOUND);
    // And the console host serves nothing else of the app's.
    for path in [
        "/api/health",
        "/api/auth/register",
        "/.well-known/ofscp-provider",
        &format!("/media/{}/a.txt", "A".repeat(32)),
        "/admin/",
        "/",
    ] {
        assert_eq!(
            status(&env, to(CONSOLE, None, get(path))).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[tokio::test]
async fn the_console_accepts_only_its_own_origin() {
    let env = three_hosts().await;
    for origin in [
        "https://providera.com",
        "https://files.providera.com",
        "http://admin.providera.com",
    ] {
        let res = admin::send(&env, to(CONSOLE, Some(origin), setup_request())).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{origin}: {}", res.json);
    }
    let console = Some("https://admin.providera.com");
    let res = admin::send(&env, to(CONSOLE, console, setup_request())).await;
    assert!(res.status.is_success(), "{}: {}", res.status, res.json);
}

#[tokio::test]
async fn the_domain_serves_the_api_and_moves_the_old_console() {
    let env = three_hosts().await;
    // No admin API on the domain: the setup token is not even read.
    let domain = Some("https://providera.com");
    let res = admin::send(&env, to(DOMAIN, domain, setup_request())).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.json);
    let console = Some("https://admin.providera.com");
    let res = admin::send(&env, to(CONSOLE, console, setup_request())).await;
    assert!(res.status.is_success(), "{}: {}", res.status, res.json);

    for (path, location) in [
        ("/admin", "https://admin.providera.com/"),
        ("/admin/", "https://admin.providera.com/"),
        (
            "/admin/accounts?q=al",
            "https://admin.providera.com/accounts?q=al",
        ),
    ] {
        let (status, headers, _) = fetch(&env, to(DOMAIN, None, get(path))).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY, "{path}");
        assert_eq!(headers[LOCATION], location, "{path}");
    }
    assert_eq!(
        status(&env, to(DOMAIN, None, get("/api/health"))).await,
        StatusCode::OK
    );
    assert_eq!(
        status(&env, to(DOMAIN, None, get("/.well-known/ofscp-provider"))).await,
        StatusCode::OK
    );
    // The attachment host serves neither the API nor the console.
    for path in ["/api/health", "/api/admin/session", "/admin/"] {
        assert_eq!(
            status(&env, to(FILES, None, get(path))).await,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[tokio::test]
async fn on_one_host_the_console_stays_on_the_domain() {
    let env = common::accounts::env().await;
    let domain = Some("https://providera.com");
    let res = admin::send(&env, to(DOMAIN, domain, setup_request())).await;
    assert!(res.status.is_success(), "{}: {}", res.status, res.json);
    let res = admin::send(&env, to(DOMAIN, domain, login_request())).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(
        status(&env, to(DOMAIN, None, get("/admin/"))).await,
        StatusCode::NOT_FOUND
    );
}
