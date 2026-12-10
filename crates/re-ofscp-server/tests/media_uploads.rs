//! Two-step uploads (§5.8 *Pre-signed uploads (Optional)*;
//! src/media/presign.rs): `POST /api/media/uploads`, then a `PUT` of the
//! bytes to its `uploadUrl`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::groups::{call, local, remote};
use common::media::{PNG_2X3, fetch, get, media_env, path_of};
use common::media_refs::{HOUR, at, carrying, holders, id, row, sweep_at, usage};
use common::messages::{assert_problem, post, public_channel};
use re_ofscp_server::media::rows::AWAITING;
use re_ofscp_server::media::upload::hash;
use serde_json::{Value, json};

const MP4: &[u8] = include_bytes!("fixtures/media/clip.mp4");

/// The `POST /api/media/uploads` body describing `bytes`.
fn describing(bytes: &[u8], mime: &str, filename: &str) -> Value {
    json!({ "size": bytes.len(), "hash": hash(bytes), "mime": mime, "filename": filename })
}

/// `PUT` `bytes` to `url`, with `origin` when given: status, headers, body.
async fn put(
    env: &common::accounts::Env,
    url: &str,
    bytes: &[u8],
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let req = Request::builder()
        .method("PUT")
        .uri(path_of(url))
        .header("host", "providera.com")
        .header("origin", "https://client.example")
        .header("content-type", "application/octet-stream")
        .body(Body::from(bytes.to_vec()))
        .unwrap();
    fetch(env, req).await
}

#[tokio::test]
async fn a_two_step_upload_becomes_usable_once_its_bytes_arrive() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let (status, started) = call(
        &env,
        Some(&alice),
        "POST",
        "/api/media/uploads",
        Some(describing(MP4, "video/mp4", "clip.mp4")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{started}");
    let att = started["attachment"].clone();
    common::schema("attachment.json")
        .validate(&att)
        .unwrap_or_else(|e| panic!("{e}: {att}"));
    assert_eq!(att["mime"], "video/mp4");
    assert_eq!(att["size"], MP4.len());
    assert_eq!(att["hash"], hash(MP4));
    let url = started["uploadUrl"].as_str().unwrap();
    assert!(
        url.starts_with("https://providera.com/media/uploads/"),
        "{url}"
    );
    // Charged at once, for the declared size; nothing stored or served.
    assert_eq!(usage(&env, &alice.actor).await, MP4.len() as i64);
    assert_eq!(row(&env, id(&att)).await.unwrap().state, AWAITING);
    assert!(store.keys().is_empty());
    let (status, _, _) = get(&env, "GET", att["url"].as_str().unwrap(), &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Not usable before its bytes arrive.
    let (status, body) = common::messages::call(
        &env,
        Some(&alice),
        "POST",
        &chan.messages(),
        Some(carrying(&[&att])),
    )
    .await;
    assert_problem(status, StatusCode::BAD_REQUEST, &body);

    let (status, headers, _) = put(&env, url, MP4).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert!(headers.get("access-control-allow-credentials").is_none());
    // Served, stored once, and usable: the message keeps the provider's
    // record, with what the bytes showed.
    let (status, _, served) = get(&env, "GET", att["url"].as_str().unwrap(), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(served, MP4);
    let m = post(&env, &alice, &chan, carrying(&[&att])).await;
    let kept = &m["attachments"][0];
    assert_eq!(kept["url"], att["url"]);
    assert_eq!((&kept["width"], &kept["height"]), (&160.into(), &90.into()));
    assert!(
        (kept["durationMs"].as_i64().unwrap() - 2000).abs() <= 50,
        "{kept}"
    );
    assert_eq!(holders(&env, id(&att)).await, [format!("m {}", id(&m))]);
    // The bytes go once: the URL opens nothing now.
    let (status, _, _) = put(&env, url, MP4).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bytes_that_do_not_match_are_refused_and_can_be_sent_again() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (_, started) = call(
        &env,
        Some(&alice),
        "POST",
        "/api/media/uploads",
        Some(describing(PNG_2X3, "image/png", "a.png")),
    )
    .await;
    let url = started["uploadUrl"].as_str().unwrap();
    let mut other = PNG_2X3.to_vec();
    *other.last_mut().unwrap() ^= 1;
    for bytes in [&PNG_2X3[1..], &other[..]] {
        let (status, _, body) = put(&env, url, bytes).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
    assert!(store.keys().is_empty());
    let (status, _, _) = put(&env, url, PNG_2X3).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // An image gets its size from its bytes.
    let rec: Value =
        serde_json::from_str(&row(&env, id(&started["attachment"])).await.unwrap().doc).unwrap();
    assert_eq!((&rec["width"], &rec["height"]), (&2.into(), &3.into()));
}

#[tokio::test]
async fn a_body_longer_than_declared_is_refused_unread() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (_, started) = call(
        &env,
        Some(&alice),
        "POST",
        "/api/media/uploads",
        Some(describing(PNG_2X3, "image/png", "a.png")),
    )
    .await;
    let url = started["uploadUrl"].as_str().unwrap();
    let mut longer = PNG_2X3.to_vec();
    longer.push(0);
    let (status, _, body) = put(&env, url, &longer).await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert!(store.keys().is_empty());
    // Still awaiting: the right bytes are taken.
    let (status, _, _) = put(&env, url, PNG_2X3).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_inline_type_the_bytes_do_not_confirm_is_discarded() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let script = b"<script>alert(1)</script>";
    let (_, started) = call(
        &env,
        Some(&alice),
        "POST",
        "/api/media/uploads",
        Some(describing(script, "image/png", "a.png")),
    )
    .await;
    let url = started["uploadUrl"].as_str().unwrap();
    let (status, _, _) = put(&env, url, script).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Gone, with its charge: it never becomes referenceable (§5.8 MUST).
    assert!(row(&env, id(&started["attachment"])).await.is_none());
    assert_eq!(usage(&env, &alice.actor).await, 0);
    assert!(store.keys().is_empty());
    let (status, _, _) = put(&env, url, script).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_the_url_it_was_given_opens_an_upload() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (_, started) = call(
        &env,
        Some(&alice),
        "POST",
        "/api/media/uploads",
        Some(describing(PNG_2X3, "image/png", "a.png")),
    )
    .await;
    let url = started["uploadUrl"].as_str().unwrap();
    let (base, secret) = url.rsplit_once('/').unwrap();
    let wrong = format!("{base}/{}", "A".repeat(secret.len()));
    let other_id = url.replace(id(&started["attachment"]), "att_nothing");
    for bad in [wrong.as_str(), other_id.as_str()] {
        let (status, _, _) = put(&env, bad, PNG_2X3).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
    }
}

#[tokio::test]
async fn an_upload_whose_bytes_never_arrive_is_swept() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (_, started) = call(
        &env,
        Some(&alice),
        "POST",
        "/api/media/uploads",
        Some(describing(PNG_2X3, "image/png", "a.png")),
    )
    .await;
    let upload_id = id(&started["attachment"]).to_owned();
    // Too late: the window has passed.
    at(&env, HOUR + 1);
    let (status, _, _) = put(&env, started["uploadUrl"].as_str().unwrap(), PNG_2X3).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Not before its window ends; then removed, its charge given back.
    sweep_at(&env, HOUR - 60).await;
    assert!(row(&env, &upload_id).await.is_some());
    sweep_at(&env, HOUR + 1).await;
    assert!(row(&env, &upload_id).await.is_none());
    assert_eq!(usage(&env, &alice.actor).await, 0);
}

#[tokio::test]
async fn what_may_start_an_upload() {
    let (env, _) = media_env(&[("MEDIA_MAX_UPLOAD_BYTES", "1024")]).await;
    let alice = local(&env, "alice").await;
    let path = "/api/media/uploads";
    let good = describing(PNG_2X3, "image/png", "a.png");
    // Unsigned: 401. Another provider's user: 403.
    let (status, _) = call(&env, None, "POST", path, Some(good.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let mallory = remote("mallory", "evil.example");
    let (status, _) = call(&env, Some(&mallory), "POST", path, Some(good.clone())).await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
        "{status}"
    );
    // Over the upload limit: 413.
    let big = json!({ "size": 1025, "hash": hash(b"x") });
    let (status, _) = call(&env, Some(&alice), "POST", path, Some(big)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // Malformed: 400.
    for bad in [
        json!({ "size": 3 }),
        json!({ "size": 3, "hash": "sha-256:nope" }),
        json!({ "size": 3, "hash": hash(b"abc"), "mime": "not a type" }),
        json!({ "size": 3, "hash": hash(b"abc"), "target": "not an authority!" }),
        json!({ "size": 3, "hash": hash(b"abc"), "colour": "blue" }),
    ] {
        let (status, body) = call(&env, Some(&alice), "POST", path, Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    // Nothing was charged for any of them.
    assert_eq!(usage(&env, &alice.actor).await, 0);
}

#[tokio::test]
async fn the_upload_url_answers_a_preflight_for_put() {
    let (env, _) = media_env(&[]).await;
    let req = Request::builder()
        .method("OPTIONS")
        .uri("/media/uploads/att_x/secret")
        .header("host", "providera.com")
        .header("origin", "https://client.example")
        .header("access-control-request-method", "PUT")
        .header("access-control-request-headers", "content-type")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = fetch(&env, req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(headers["access-control-allow-origin"], "*");
    assert!(
        headers["access-control-allow-methods"]
            .to_str()
            .unwrap()
            .contains("PUT")
    );
    assert!(
        headers["access-control-allow-headers"]
            .to_str()
            .unwrap()
            .contains("content-type")
    );
    assert!(headers.get("access-control-allow-credentials").is_none());
}
