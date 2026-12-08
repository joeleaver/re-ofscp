//! The web sign-up page at the account-invite link (spec §4.1.1,
//! docs/decisions/0035): its headers, what it shows in each registration
//! mode, and that the invite token in its URL reaches no log.

mod common;

use axum::body::Body;
use axum::http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, Request, StatusCode};
use common::accounts::{EnvOptions, env, env_with, post_json};
use common::harness::SIGNED_AT;
use common::media::media_env;
use common::web::{assert_secured, capture_logs, get, get_on, header};
use serde_json::json;
use tower::ServiceExt;

/// A trailing slash is another path, which no route serves; the link's
/// token in it must still reach no log.
const TRAILING_SLASH: StatusCode = StatusCode::NOT_FOUND;

const ASSETS: [(&str, &str); 3] = [
    ("/web/pages.css", "text/css; charset=utf-8"),
    ("/web/common.js", "text/javascript; charset=utf-8"),
    ("/web/register.js", "text/javascript; charset=utf-8"),
];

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
        // Revalidation of an unchanged file answers 304 with no body.
        let tag = header(&h, ETAG).to_owned();
        assert!(tag.starts_with('"') && tag.ends_with('"'), "{path}: {tag}");
        for if_none_match in [tag.clone(), format!("W/{tag}"), "\"x\", *".to_owned()] {
            let (s, h, body) = get_with(&env.app, path, &if_none_match).await;
            assert_eq!(s, StatusCode::NOT_MODIFIED, "{path} {if_none_match}");
            assert_secured(&h, path);
            assert_eq!(header(&h, ETAG), tag, "{path}");
            assert_eq!(header(&h, CACHE_CONTROL), "no-cache", "{path}");
            assert!(body.is_empty(), "{path}");
        }
        let (s, _, body) = get_with(&env.app, path, "\"stale\"").await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert!(!body.is_empty(), "{path}");
    }
    // Only GET: the form's fallback `action` (scripts off) answers 405.
    let req = Request::post("/register")
        .header("host", "providera.com")
        .body(Body::from("handle=a&password=b"))
        .unwrap();
    let res = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_secured(res.headers(), "POST /register");
    assert_eq!(
        header(res.headers(), CONTENT_TYPE),
        "application/problem+json"
    );
    assert_eq!(header(res.headers(), ALLOW), "GET,HEAD");
}

/// GET `path` on the provider's host with `If-None-Match: tag`.
async fn get_with(app: &axum::Router, path: &str, tag: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::get(path)
        .header("host", "providera.com")
        .header(IF_NONE_MATCH, tag)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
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

/// The pages and their files are served on the provider's own host only:
/// the admin console's host and the attachment host answer 404.
#[tokio::test]
async fn the_pages_are_not_served_on_the_console_or_attachment_host() {
    let (env, _) = media_env(&[
        ("ADMIN_BASE_URL", "https://admin.providera.com"),
        ("MEDIA_BASE_URL", "https://files.providera.net"),
    ])
    .await;
    for path in ["/register", "/recover", "/web/common.js"] {
        for host in ["admin.providera.com", "files.providera.net"] {
            let (s, _, _) = get_on(&env.app, host, path).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{host}{path}");
        }
        let (s, _, _) = get_on(&env.app, "providera.com", path).await;
        assert_eq!(s, StatusCode::OK, "{path}");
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

    let (logs, _guard) = capture_logs();

    // The link as shared, the same with more in its query or a trailing
    // slash; then the page's own post, which spends the token.
    for (path, status) in [
        (format!("/register?invite={token}"), StatusCode::OK),
        (format!("/register?x=1&invite={token}"), StatusCode::OK),
        (format!("/register/?invite={token}"), TRAILING_SLASH),
    ] {
        let (s, _, _) = get(&env.app, &path).await;
        assert_eq!(s, status, "{path}");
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

    let text = logs.text();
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
