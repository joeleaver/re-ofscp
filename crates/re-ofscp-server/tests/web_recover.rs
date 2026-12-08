//! The web recovery page at the recovery link (spec §4.1.3,
//! docs/decisions/0035 and 0033): its headers, that it is served with or
//! without recovery mail, that it names the provider before any field, and
//! that the token in its URL reaches no log.

mod common;

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use common::accounts::{Env, EnvOptions, env_with};
use common::harness::SIGNED_AT;
use common::media::media_env;
use common::recovery::{assert_problem, confirm, mail_env, recover, register, settle};
use common::web::{assert_secured, capture_logs, get, get_on, header};
use tower::ServiceExt;

const NEW_PASSWORD: &str = "a brand new passphrase";

/// A provider with open registration and no mail transport: recovery
/// tokens come only from admins.
async fn no_mail_env() -> Env {
    env_with(EnvOptions {
        registration: Some("open"),
        ..EnvOptions::default()
    })
    .await
}

#[tokio::test]
async fn the_page_and_its_script_carry_the_headers() {
    let (env, _) = mail_env().await;
    for path in ["/recover", "/recover?token=rt_x"] {
        let (s, h, body) = get(&env.app, path).await;
        assert_eq!(s, StatusCode::OK, "{path}");
        assert_secured(&h, path);
        assert_eq!(header(&h, CACHE_CONTROL), "no-store", "{path}");
        assert_eq!(header(&h, CONTENT_TYPE), "text/html; charset=utf-8");
        assert!(
            !body.contains("<script>") && !body.contains("<style"),
            "{body}"
        );
        assert!(!body.contains(" style="), "{body}");
        for asset in ["/web/pages.css", "/web/common.js", "/web/recover.js"] {
            assert!(body.contains(&format!("\"{asset}\"")), "{asset} in {body}");
        }
    }
    let (s, h, body) = get(&env.app, "/web/recover.js").await;
    assert_eq!(s, StatusCode::OK);
    assert_secured(&h, "/web/recover.js");
    assert_eq!(header(&h, CONTENT_TYPE), "text/javascript; charset=utf-8");
    assert_eq!(header(&h, CACHE_CONTROL), "no-cache");
    assert!(body.contains("/api/auth/recover/confirm"), "{body}");
    // Only GET: the form's fallback `action` (scripts off) answers 405.
    let req = Request::post("/recover")
        .header("host", "providera.com")
        .body(Body::from("token=a&password=b"))
        .unwrap();
    let res = env.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn the_page_names_the_provider_before_any_field() {
    let (env, _) = mail_env().await;
    let (_, _, body) = get(&env.app, "/recover?token=rt_secret_in_query").await;
    // In the page itself, not only its <title>.
    let main = body.find("<main>").unwrap();
    let authority = main + body[main..].find("providera.com").unwrap();
    assert!(authority < body.find("<input").unwrap(), "{body}");
    assert!(
        body.contains("<title>Set a new password · providera.com</title>"),
        "{body}"
    );
    for id in ["token", "password", "password2"] {
        assert!(body.contains(&format!("<label for=\"{id}\">")), "{id}");
    }
    assert!(body.contains("data-source=\"mail\""), "{body}");
    // The server never echoes the query's token; the script reads it.
    assert!(!body.contains("rt_secret_in_query"), "{body}");
}

/// Confirm works without mail, for admin-issued tokens (0033), so the page
/// is served too, pointing at an administrator for a new code.
#[tokio::test]
async fn without_mail_the_page_is_served_for_admin_issued_codes() {
    let env = no_mail_env().await;
    assert!(!env.state.recovery.enabled());
    let (s, h, body) = get(&env.app, "/recover").await;
    assert_eq!(s, StatusCode::OK);
    assert_secured(&h, "/recover");
    assert!(body.contains("data-source=\"admin\""), "{body}");
    assert!(body.contains("an administrator of this provider"), "{body}");
    assert!(!body.contains("recovery mail"), "{body}");
}

#[tokio::test]
async fn the_page_is_not_served_on_the_console_host() {
    let (env, _) = media_env(&[("ADMIN_BASE_URL", "https://admin.providera.com")]).await;
    let (s, _, _) = get_on(&env.app, "admin.providera.com", "/recover").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = get_on(&env.app, "providera.com", "/recover").await;
    assert_eq!(s, StatusCode::OK);
}

/// Fetch the link for `token` as shared and with variations, then spend
/// the token as the page does (a refused password first, which keeps it;
/// then the reset; then once more, refused), capturing every log level.
/// Fails if `token` appears in the log, or if the page was not logged.
async fn assert_link_and_confirm_log_no_token(env: &Env, token: &str) {
    let (logs, _guard) = capture_logs();
    for path in [
        format!("/recover?token={token}"),
        format!("/recover?x=1&token={token}"),
        format!("/recover/?token={token}"),
    ] {
        get(&env.app, &path).await;
    }
    let (s, _, _) = get(&env.app, &format!("/recover?token={token}")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, j, _) = confirm(env, token, "short", "10.9.0.2").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "bad_request");
    let (s, _, text) = confirm(env, token, NEW_PASSWORD, "10.9.0.2").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{text}");
    let (s, j, _) = confirm(env, token, NEW_PASSWORD, "10.9.0.2").await;
    assert_problem(s, &j, StatusCode::BAD_REQUEST, "recovery_token_invalid");

    let text = logs.text();
    let secret = token.trim_start_matches("rt_");
    assert!(
        !text.contains(secret),
        "a recovery token was logged:\n{text}"
    );
    assert!(
        text.contains("\"/recover\""),
        "the page was not logged:\n{text}"
    );
}

// Current-thread runtimes, so the thread-local subscriber sees every span
// and event the requests make.
#[tokio::test(flavor = "current_thread")]
async fn a_mailed_token_in_the_link_reaches_no_log() {
    let (env, mail) = mail_env().await;
    register(&env, "alice", Some("alice@mail.example"), "10.9.0.3").await;
    let (s, _, text, _) = recover(&env, "alice", "10.9.0.4").await;
    assert_eq!(s, StatusCode::ACCEPTED, "{text}");
    settle(&env).await;
    let token = mail.sent()[0].token();
    assert_link_and_confirm_log_no_token(&env, &token).await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_admin_issued_token_in_the_link_reaches_no_log() {
    let env = no_mail_env().await;
    register(&env, "alice", None, "10.9.0.3").await;
    let token = env
        .state
        .recovery
        .issue_for_admin("alice", "root", SIGNED_AT.unix_timestamp())
        .await
        .unwrap()
        .token;
    assert_link_and_confirm_log_no_token(&env, &token).await;
}
