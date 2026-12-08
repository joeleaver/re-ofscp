//! Serving attachments (§5.8 *Serving attachments*): capability URLs on
//! our own server, their headers, ranges, CORS (§3.4), and signatures.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::accounts::Env;
use common::groups::{Party, local};
use common::media::{PNG_2X3, fetch, file, get, media_env, path_of, upload};
use serde_json::Value;

/// Upload one file as a new local account `alice`.
async fn uploaded(env: &Env, name: &'static str, ct: &'static str, bytes: &[u8]) -> Value {
    let alice = local(env, "alice").await;
    uploaded_by(env, &alice, name, ct, bytes).await
}

async fn uploaded_by(
    env: &Env,
    by: &Party,
    name: &'static str,
    ct: &'static str,
    bytes: &[u8],
) -> Value {
    let (status, body) = upload(env, Some(by), &[file("file", name, ct, bytes)]).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

#[tokio::test]
async fn an_attachment_is_served_unsigned_with_every_required_header() {
    let (env, _) = media_env(&[]).await;
    let att = uploaded(&env, "diagram.png", "image/png", PNG_2X3).await;
    let url = att["url"].as_str().unwrap();
    let (status, h, body) = get(&env, "GET", url, &[("origin", "https://elsewhere.example")]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, PNG_2X3);
    let header = |n: &str| h.get(n).map(|v| v.to_str().unwrap().to_owned());
    assert_eq!(header("content-type").as_deref(), Some("image/png"));
    assert_eq!(header("content-length"), Some(PNG_2X3.len().to_string()));
    assert_eq!(
        header("content-disposition").as_deref(),
        Some("inline; filename=\"diagram.png\"")
    );
    assert_eq!(header("x-content-type-options").as_deref(), Some("nosniff"));
    assert!(
        header("content-security-policy")
            .unwrap()
            .starts_with("sandbox")
    );
    let cache = header("cache-control").unwrap();
    assert!(
        cache.starts_with("private") && !cache.contains("public"),
        "{cache}"
    );
    assert_eq!(
        header("cross-origin-resource-policy").as_deref(),
        Some("cross-origin")
    );
    assert_eq!(header("referrer-policy").as_deref(), Some("no-referrer"));
    assert_eq!(header("accept-ranges").as_deref(), Some("bytes"));
    assert!(header("etag").is_some());
    // §3.4 for attachment URLs: any origin, never credentials.
    assert_eq!(header("access-control-allow-origin").as_deref(), Some("*"));
    assert!(header("access-control-allow-credentials").is_none());
    assert!(
        header("access-control-expose-headers")
            .unwrap()
            .contains("content-range")
    );
}

#[tokio::test]
async fn files_a_browser_would_run_are_downloads() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    for (name, ct) in [
        ("page.html", "text/html"),
        ("pic.svg", "image/svg+xml"),
        ("blob", "application/octet-stream"),
    ] {
        let att = uploaded_by(&env, &alice, name, ct, b"<svg onload=alert(1)/>").await;
        let (_, h, _) = get(&env, "GET", att["url"].as_str().unwrap(), &[]).await;
        let disposition = h["content-disposition"].to_str().unwrap();
        assert!(
            disposition.starts_with("attachment;"),
            "{ct}: {disposition}"
        );
        assert_eq!(
            h["content-type"].to_str().unwrap(),
            att["mime"].as_str().unwrap()
        );
    }
}

#[tokio::test]
async fn head_ranges_and_revalidation() {
    let (env, _) = media_env(&[]).await;
    let bytes = b"0123456789";
    let att = uploaded(&env, "digits.txt", "text/plain", bytes).await;
    let url = att["url"].as_str().unwrap();
    let (status, h, body) = get(&env, "HEAD", url, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(h["content-length"], "10");
    let (status, h, body) = get(&env, "GET", url, &[("range", "bytes=2-5")]).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, b"2345");
    assert_eq!(h["content-range"], "bytes 2-5/10");
    assert_eq!(h["content-length"], "4");
    let (_, _, body) = get(&env, "GET", url, &[("range", "bytes=-3")]).await;
    assert_eq!(body, b"789");
    let (status, h, _) = get(&env, "GET", url, &[("range", "bytes=10-")]).await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(h["content-range"], "bytes */10");
    let (_, h, _) = get(&env, "GET", url, &[]).await;
    let etag = h["etag"].to_str().unwrap().to_owned();
    let (status, h, body) = get(&env, "GET", url, &[("if-none-match", &etag)]).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());
    assert_eq!(h["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn only_the_exact_url_is_served() {
    let (env, _) = media_env(&[]).await;
    let att = uploaded(&env, "a.txt", "text/plain", b"secret").await;
    let path = path_of(att["url"].as_str().unwrap());
    let (prefix, _) = path.rsplit_once('/').unwrap();
    let token = prefix.trim_start_matches("/media/");
    let other_token: String = token
        .chars()
        .map(|c| if c == 'A' { 'B' } else { 'A' })
        .collect();
    for bad in [
        format!("{prefix}/b.txt"),
        format!("/media/{other_token}/a.txt"),
        format!("/media/{}/a.txt", &token[1..]),
        prefix.to_owned(),
        "/media/".to_owned(),
    ] {
        let url = format!("https://providera.com{bad}");
        let (status, _, body) = get(&env, "GET", &url, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
        assert!(!String::from_utf8_lossy(&body).contains("secret"));
    }
}

#[tokio::test]
async fn a_preflight_allows_unsigned_reads() {
    let (env, _) = media_env(&[]).await;
    let att = uploaded(&env, "a.txt", "text/plain", b"x").await;
    let req = Request::builder()
        .method("OPTIONS")
        .uri(path_of(att["url"].as_str().unwrap()))
        .header("host", "providera.com")
        .header("origin", "https://client.example")
        .header("access-control-request-method", "GET")
        .header("access-control-request-headers", "range")
        .body(Body::empty())
        .unwrap();
    let (status, h, _) = fetch(&env, req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(h["access-control-allow-origin"], "*");
    assert!(
        h["access-control-allow-methods"]
            .to_str()
            .unwrap()
            .contains("GET")
    );
    assert!(
        h["access-control-allow-headers"]
            .to_str()
            .unwrap()
            .contains("range")
    );
    assert!(h.get("access-control-allow-credentials").is_none());
}

#[tokio::test]
async fn signing_headers_are_checked_only_on_our_own_authority() {
    let (env, _) = media_env(&[]).await;
    let att = uploaded(&env, "a.txt", "text/plain", b"x").await;
    let path = path_of(att["url"].as_str().unwrap());
    let half_signed = |host: &str| {
        Request::builder()
            .uri(&path)
            .header("host", host)
            .header("x-ofscp-nonce", "abc")
            .body(Body::empty())
            .unwrap()
    };
    // On our authority a (half-)signed request must verify (§4.5).
    let (status, _, _) = fetch(&env, half_signed("providera.com")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // On another host it is served as an unsigned GET (§5.8).
    let (status, _, body) = fetch(&env, half_signed("media.providera.net")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"x");
}

#[tokio::test]
async fn without_storage_attachment_paths_are_404() {
    let env = common::accounts::env().await;
    let url = format!("https://providera.com/media/{}/a.txt", "A".repeat(32));
    let (status, _, _) = get(&env, "GET", &url, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_separate_media_host_serves_attachments_and_nothing_else() {
    let (env, _) = media_env(&[("MEDIA_BASE_URL", "https://files.providera.net")]).await;
    let att = uploaded(&env, "a.txt", "text/plain", b"x").await;
    let url = att["url"].as_str().unwrap();
    let path = url
        .strip_prefix("https://files.providera.net")
        .expect("an attachment URL on the media host");
    assert!(path.starts_with("/media/"), "{url}");
    let to = |host: &str, path: &str| {
        Request::builder()
            .uri(path)
            .header("host", host)
            .body(Body::empty())
            .unwrap()
    };
    let (status, _, body) = fetch(&env, to("files.providera.net", path)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"x");
    for (host, path) in [
        ("providera.com", path),
        ("files.providera.net", "/api/health"),
        ("files.providera.net", "/.well-known/ofscp-provider"),
    ] {
        let (status, _, _) = fetch(&env, to(host, path)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{host}{path}");
    }
    let (status, _, _) = fetch(&env, to("providera.com", "/api/health")).await;
    assert_eq!(status, StatusCode::OK);
}
