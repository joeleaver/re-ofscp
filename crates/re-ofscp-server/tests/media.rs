//! `POST /api/media` (§5.8): what is stored and returned, the limits, the
//! quota, and who may upload. Serving is in tests/media_serve.rs.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::accounts::{EnvOptions, env, env_with};
use common::groups::{local, remote};
use common::media::{PNG_2X3, file, form, media_env, text, upload, upload_body};
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::store::{ObjectBody, ObjectStore, StoreError, StoreFuture};
use serde_json::Value;

async fn upload_rows(env: &common::accounts::Env, uploader: &str) -> Vec<Value> {
    let q = Ql::new("Upload.filter(.uploader == ")
        .str(uploader)
        .raw(")");
    env.state
        .db
        .fetch::<Value>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.data)
        .collect()
}

async fn usage(env: &common::accounts::Env, owner: &str) -> Option<i64> {
    let media = env.state.media.as_ref().unwrap();
    media.rows().usage(owner).await.unwrap()
}

#[tokio::test]
async fn an_image_upload_returns_its_hosted_attachment() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "diagram.png", "image/png", PNG_2X3)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    common::schema("attachment.json")
        .validate(&body)
        .unwrap_or_else(|e| panic!("{e}: {body}"));
    assert!(body["id"].as_str().unwrap().starts_with("att_"));
    assert_eq!(body["mime"], "image/png");
    assert_eq!(body["size"], PNG_2X3.len());
    assert_eq!(body["filename"], "diagram.png");
    assert_eq!(body["width"], 2);
    assert_eq!(body["height"], 3);
    assert!(body.get("expiresAt").is_none());
    assert!(body.get("thumbnail").is_none());
    let hash = body["hash"].as_str().unwrap();
    assert!(
        hash.starts_with("sha-256:") && hash.ends_with('='),
        "{hash}"
    );
    let url = body["url"].as_str().unwrap();
    let rest = url.strip_prefix("https://providera.com/media/").unwrap();
    let (token, name) = rest.split_once('/').unwrap();
    assert_eq!(token.len(), 32);
    assert_eq!(name, "diagram.png");
    // Stored once, under the upload's id, with nothing of the URL in the key.
    let id = body["id"].as_str().unwrap();
    assert_eq!(store.keys(), vec![format!("media/{id}/file")]);
    assert_eq!(store.bytes(&format!("media/{id}/file")).unwrap(), PNG_2X3);
    // A live, local upload, pending for 24 hours, charged to alice.
    let rows = upload_rows(&env, &alice.actor).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["state"], "live");
    assert_eq!(rows[0]["local"], true);
    assert_eq!(rows[0]["target"], "providera.com");
    let created = rows[0]["created_at"].as_i64().unwrap();
    assert_eq!(
        rows[0]["sweep_at"].as_i64().unwrap(),
        created + 24 * 60 * 60
    );
    assert_eq!(usage(&env, &alice.actor).await, Some(PNG_2X3.len() as i64));
}

#[tokio::test]
async fn types_shown_inline_need_the_bytes_to_confirm_them() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let cases: [(&str, &[u8], &str); 5] = [
        // Declared inline, bytes say otherwise: never recorded inline.
        (
            "image/png",
            b"<script>alert(1)</script>",
            "application/octet-stream",
        ),
        ("video/mp4", b"plain text", "application/octet-stream"),
        // Not inline: recorded as declared.
        ("text/html", b"<p>hi</p>", "text/html"),
        ("image/svg+xml", b"<svg/>", "image/svg+xml"),
        // Declared wrongly, bytes are a PNG: the bytes win.
        ("application/pdf", PNG_2X3, "image/png"),
    ];
    for (declared, bytes, recorded) in cases {
        let (status, body) =
            upload(&env, Some(&alice), &[file("file", "f", declared, bytes)]).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["mime"], recorded, "declared {declared}");
    }
}

#[tokio::test]
async fn supplied_dimensions_fill_only_what_was_not_determined() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    // A PNG's header decides; the supplied values are ignored.
    let (_, png) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "a.png", "image/png", PNG_2X3),
            text("width", "999"),
            text("height", "999"),
            text("durationMs", "5"),
        ],
    )
    .await;
    assert_eq!((&png["width"], &png["height"]), (&2.into(), &3.into()));
    assert_eq!(png["durationMs"], 5);
    // Nothing determined: the supplied values are copied.
    let (status, other) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "a.bin", "application/x-thing", b"\x00\x01"),
            text("width", "640"),
            text("height", "480"),
            text("durationMs", "42000"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(other["width"], 640);
    assert_eq!(other["height"], 480);
    assert_eq!(other["durationMs"], 42000);
    // Not a non-negative integer: 400.
    let (status, _) = upload(
        &env,
        Some(&alice),
        &[file("file", "a", "text/plain", b"x"), text("width", "-1")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_thumbnail_is_stored_with_its_parent() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "clip.bin", "application/x-clip", b"clip bytes"),
            file("thumbnail", "poster.png", "image/png", PNG_2X3),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    common::schema("attachment.json").validate(&body).unwrap();
    let thumb = &body["thumbnail"];
    assert_eq!(thumb["mime"], "image/png");
    assert_eq!(thumb["size"], PNG_2X3.len());
    assert_eq!((&thumb["width"], &thumb["height"]), (&2.into(), &3.into()));
    assert_ne!(thumb["id"], body["id"]);
    assert_ne!(thumb["url"], body["url"]);
    assert!(thumb.get("thumbnail").is_none());
    let id = body["id"].as_str().unwrap();
    let mut keys = store.keys();
    keys.sort();
    assert_eq!(
        keys,
        vec![format!("media/{id}/file"), format!("media/{id}/thumb")]
    );
    assert_eq!(
        usage(&env, &alice.actor).await,
        Some((b"clip bytes".len() + PNG_2X3.len()) as i64)
    );
    // A thumbnail that is not a raster image: 400, nothing stored.
    for bytes in [&b"<svg/>"[..], b"not an image"] {
        let (status, _) = upload(
            &env,
            Some(&alice),
            &[
                file("file", "a", "text/plain", b"x"),
                file("thumbnail", "t", "image/png", bytes),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(store.keys().len(), 2);
}

#[tokio::test]
async fn a_target_is_recorded_and_makes_a_remote_upload() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "a.txt", "text/plain", b"hi"),
            text("target", "ProviderB.com:443"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.get("target").is_none());
    // A remote upload's `url` is stable: no `expiresAt` (§5.8).
    assert!(body.get("expiresAt").is_none(), "{body}");
    assert!(body["url"].is_string(), "{body}");
    let rows = upload_rows(&env, &alice.actor).await;
    assert_eq!(rows[0]["target"], "providerb.com");
    assert_eq!(rows[0]["local"], false);
    // Remote uploads are never swept (§5.8 *Revocation*).
    assert_eq!(rows[0]["sweep_at"], 0);
    // Naming ourselves is a local upload.
    upload(
        &env,
        Some(&alice),
        &[
            file("file", "a.txt", "text/plain", b"hi"),
            text("target", "providera.com"),
        ],
    )
    .await;
    let rows = upload_rows(&env, &alice.actor).await;
    assert_eq!(rows.iter().filter(|r| r["local"] == true).count(), 1);
    // Not an authority: 400.
    let (status, _) = upload(
        &env,
        Some(&alice),
        &[file("file", "a", "text/plain", b"x"), text("target", "a b")],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn only_signed_local_users_upload() {
    let bob = remote("bob", "providerb.com");
    let store = Arc::new(re_ofscp_server::media::store::MemoryStore::new());
    let mut keys = re_ofscp_server::signing::StaticKeys::default();
    keys = keys.with(bob.id(), &bob.key_id, bob.key.verifying_key());
    let env = env_with(EnvOptions {
        media_store: Some(store.clone()),
        remote: Some(keys),
        ..Default::default()
    })
    .await;
    let parts = [file("file", "a.txt", "text/plain", b"hi")];
    let (status, _) = upload(&env, None, &parts).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = upload(&env, Some(&bob), &parts).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(store.keys().is_empty());
}

#[tokio::test]
async fn bad_forms_are_400() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    for parts in [
        vec![text("width", "1")],
        vec![
            file("file", "a", "text/plain", b"x"),
            file("file", "b", "text/plain", b"y"),
        ],
        vec![
            file("file", "a", "text/plain", b"x"),
            text("caption", "no such part"),
        ],
    ] {
        let (status, body) = upload(&env, Some(&alice), &parts).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, _) = upload_body(&env, Some(&alice), b"not multipart".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(store.keys().is_empty());
}

#[tokio::test]
async fn files_over_the_limit_are_413() {
    let (env, store) = media_env(&[("MEDIA_MAX_UPLOAD_BYTES", "16")]).await;
    let alice = local(&env, "alice").await;
    let (status, _) = upload(
        &env,
        Some(&alice),
        &[file("file", "a", "text/plain", &[b'x'; 16])],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "a", "text/plain", &[b'x'; 17])],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(body["errorCode"], "payload_too_large");
    let (status, _) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "a", "text/plain", b"x"),
            file("thumbnail", "t.png", "image/png", &[0u8; 17]),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // A body past two files and the form allowance is refused unread.
    let huge = form(&[file("file", "a", "text/plain", &vec![b'x'; 70 * 1024])]);
    let (status, _) = upload_body(&env, Some(&alice), huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(store.keys().len(), 1);
}

#[tokio::test]
async fn uploads_past_the_quota_are_413() {
    let (env, store) = media_env(&[("MEDIA_USER_QUOTA_BYTES", "40")]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let parts = [file("file", "a", "text/plain", &[b'x'; 30])];
    let (status, _) = upload(&env, Some(&alice), &parts).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = upload(&env, Some(&alice), &parts).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(usage(&env, &alice.actor).await, Some(30));
    // Each account has its own.
    let (status, _) = upload(&env, Some(&bob), &parts).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(store.keys().len(), 2);
}

#[tokio::test]
async fn the_upload_budget_refuses_with_503() {
    // 4 KiB of budget holds a body of at most about 1.3 KiB (it is charged
    // three times).
    let (env, store) = media_env(&[("MEDIA_BUFFER_BYTES", "4096")]).await;
    let alice = local(&env, "alice").await;
    let (status, _) = upload(
        &env,
        Some(&alice),
        &[file("file", "a", "text/plain", &[b'x'; 1024])],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let req_body = form(&[file("file", "a", "text/plain", &[b'x'; 3000])]);
    let mut req = common::messages::request(&env, Some(&alice), "POST", "/api/media", req_body);
    req.headers_mut().insert(
        "content-type",
        format!("multipart/form-data; boundary={}", common::media::BOUNDARY)
            .parse()
            .unwrap(),
    );
    let (status, headers, _) = common::media::fetch(&env, req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key("retry-after"));
    assert_eq!(store.keys().len(), 1);
}

#[tokio::test]
async fn without_storage_uploads_are_503_and_no_limit_is_advertised() {
    let env = env().await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(&env, Some(&alice), &[file("file", "a", "text/plain", b"x")]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let doc: Value = serde_json::from_slice(&env.state.discovery.body()).unwrap();
    assert!(doc["capabilities"].get("limits").is_none());
    let (env, _) = media_env(&[("MEDIA_MAX_UPLOAD_BYTES", "12345")]).await;
    let doc: Value = serde_json::from_slice(&env.state.discovery.body()).unwrap();
    assert_eq!(doc["capabilities"]["limits"]["maxUploadBytes"], 12345);
    common::schema("provider-discovery.json")
        .validate(&doc)
        .unwrap();
}

/// A store whose writes fail.
struct BrokenStore;

impl ObjectStore for BrokenStore {
    fn put<'a>(&'a self, _: &'a str, _: bytes::Bytes, _: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async { Err(StoreError::Unavailable("down".to_owned())) })
    }
    fn get<'a>(
        &'a self,
        _: &'a str,
        _: Option<std::ops::RangeInclusive<u64>>,
    ) -> StoreFuture<'a, Option<ObjectBody>> {
        Box::pin(async { Ok(None) })
    }
    fn delete<'a>(&'a self, _: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn a_failed_store_write_undoes_the_upload() {
    let env = env_with(EnvOptions {
        media_store: Some(Arc::new(BrokenStore)),
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "a", "text/plain", b"hello")],
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(upload_rows(&env, &alice.actor).await.is_empty());
    assert_eq!(usage(&env, &alice.actor).await, Some(0));
}
