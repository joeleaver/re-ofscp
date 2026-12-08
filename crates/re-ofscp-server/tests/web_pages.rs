//! The web sign-up page at the account-invite link (spec §4.1.1,
//! docs/decisions/0035): its headers, what it shows in each registration
//! mode, and that the invite token in its URL reaches no log.

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, Request, StatusCode};
use common::accounts::{EnvOptions, env, env_with, post_json};
use common::harness::SIGNED_AT;
use common::media::media_env;
use serde_json::json;
use tower::ServiceExt;
use tracing::level_filters::LevelFilter;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
                   connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const ASSETS: [(&str, &str); 3] = [
    ("/web/pages.css", "text/css; charset=utf-8"),
    ("/web/common.js", "text/javascript; charset=utf-8"),
    ("/web/register.js", "text/javascript; charset=utf-8"),
];

/// `GET path` on `host`: status, headers, body.
async fn get_on(app: &Router, host: &str, path: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::get(path)
        .header("host", host)
        .header("x-test-ip", "10.9.0.1")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn get(app: &Router, path: &str) -> (StatusCode, HeaderMap, String) {
    get_on(app, "providera.com", path).await
}

fn header(h: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> &str {
    h.get(name).map_or("", |v| v.to_str().unwrap())
}

/// The headers every page and asset carries.
fn assert_secured(h: &HeaderMap, path: &str) {
    assert_eq!(header(h, CONTENT_SECURITY_POLICY), CSP, "{path}");
    assert_eq!(header(h, REFERRER_POLICY), "no-referrer", "{path}");
    assert_eq!(header(h, X_CONTENT_TYPE_OPTIONS), "nosniff", "{path}");
}

#[tokio::test]
async fn the_page_and_its_files_carry_the_headers() {
    let env = env().await;
    for path in ["/register", "/register?invite=ai_x"] {
        let (s, h, body) = get(&env.app, path).await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert_secured(&h, path);
        assert_eq!(header(&h, CACHE_CONTROL), "no-store", "{path}");
        assert_eq!(header(&h, CONTENT_TYPE), "text/html; charset=utf-8");
        assert!(body.contains("<html lang=\"en\">"), "{body}");
        // No inline script or style: everything comes from our own files.
        assert!(
            !body.contains("<script>") && !body.contains("<style"),
            "{body}"
        );
        assert!(!body.contains(" style="), "{body}");
        for (asset, _) in ASSETS {
            if asset != "/web/register.js" || body.contains("<form") {
                assert!(body.contains(&format!("\"{asset}\"")), "{asset} in {body}");
            }
        }
    }
    for (path, content_type) in ASSETS {
        let (s, h, body) = get(&env.app, path).await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert_secured(&h, path);
        assert_eq!(header(&h, CONTENT_TYPE), content_type, "{path}");
        assert_eq!(header(&h, CACHE_CONTROL), "no-cache", "{path}");
        assert!(!body.is_empty());
    }
    // Only GET: the form's fallback `action` (scripts off) answers 405.
    let req = Request::post("/register")
        .header("host", "providera.com")
        .body(Body::from("handle=a&password=b"))
        .unwrap();
    let res = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn an_invite_provider_asks_for_an_invite_and_names_itself() {
    let env = env().await;
    let (_, _, body) = get(&env.app, "/register?invite=ai_secret_in_query").await;
    // The authority is shown before any field.
    let authority = body.find("providera.com").unwrap();
    assert!(authority < body.find("<input").unwrap(), "{body}");
    assert!(body.contains("data-mode=\"invite\""), "{body}");
    assert!(body.contains("<label for=\"invite\">"), "{body}");
    for id in ["handle", "password", "password2", "email"] {
        assert!(body.contains(&format!("<label for=\"{id}\">")), "{id}");
    }
    // The server never echoes the query's token; the script reads it.
    assert!(!body.contains("ai_secret_in_query"), "{body}");
}

#[tokio::test]
async fn an_open_provider_asks_for_no_invite() {
    let env = env_with(EnvOptions {
        registration: Some("open"),
        ..EnvOptions::default()
    })
    .await;
    let (s, _, body) = get(&env.app, "/register").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("data-mode=\"open\""), "{body}");
    assert!(!body.contains("id=\"invite\""), "{body}");
    assert!(body.contains("<label for=\"handle\">"), "{body}");
}

#[tokio::test]
async fn a_closed_provider_says_so_and_offers_no_form() {
    let env = env_with(EnvOptions {
        registration: Some("closed"),
        ..EnvOptions::default()
    })
    .await;
    let (s, h, body) = get(&env.app, "/register?invite=ai_x").await;
    assert_eq!(s, StatusCode::OK);
    assert_secured(&h, "/register");
    assert!(body.contains("Sign-ups are closed"), "{body}");
    assert!(body.contains("providera.com"), "{body}");
    assert!(
        !body.contains("<form") && !body.contains("<input"),
        "{body}"
    );
}

#[tokio::test]
async fn the_page_is_not_served_on_the_console_host() {
    let (env, _) = media_env(&[("ADMIN_BASE_URL", "https://admin.providera.com")]).await;
    let (s, _, _) = get_on(&env.app, "admin.providera.com", "/register").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = get_on(&env.app, "providera.com", "/register").await;
    assert_eq!(s, StatusCode::OK);
}

/// Log output, shared with the subscriber that writes it.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// A current-thread runtime, so the thread-local subscriber sees every span
// and event the requests make.
#[tokio::test(flavor = "current_thread")]
async fn the_invite_token_in_the_link_reaches_no_log() {
    let env = env().await;
    let token = env
        .state
        .accounts
        .create_invite(None, None, "admin:test", SIGNED_AT.unix_timestamp())
        .await
        .unwrap()
        .token;

    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_current_span(true)
        .with_span_list(true)
        .with_max_level(LevelFilter::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // The link as shared, the same with more in its query or a trailing
    // slash; then the page's own post, which spends the token.
    for path in [
        format!("/register?invite={token}"),
        format!("/register?x=1&invite={token}"),
        format!("/register/?invite={token}"),
    ] {
        get(&env.app, &path).await;
    }
    let (s, _, _) = get(&env.app, &format!("/register?invite={token}")).await;
    assert_eq!(s, StatusCode::OK);
    let body =
        json!({"handle": "carol", "password": "correct horse battery", "inviteToken": token});
    let res = env
        .app
        .clone()
        .oneshot(post_json("/api/auth/register", body, "10.9.0.2"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    let secret = token.trim_start_matches("ai_");
    assert!(
        !text.contains(secret),
        "an invite token was logged:\n{text}"
    );
    assert!(
        text.contains("\"/register\""),
        "the page was not logged:\n{text}"
    );
}
