//! What large upload bodies cost, and who can make the provider pay it
//! (§5.8 `POST /api/media`; docs/decisions/0029 *Large signed bodies*).

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use common::accounts::{Env, EnvOptions, env_with};
use common::groups::{Party, local, remote};
use common::media::{BOUNDARY, fetch, file, form, media_env, upload};
use re_ofscp_server::media::store::{MemoryStore, ObjectBody, ObjectStore, StoreFuture};
use re_ofscp_server::signing::StaticKeys;
use tokio::sync::Notify;
use tower::ServiceExt as _;

/// An upload request by `by`, signed for the body `signed_for` and sent
/// with `body`.
fn signed_with_body(env: &Env, by: &Party, signed_for: Vec<u8>, body: Body) -> Request<Body> {
    let mut req = common::messages::request(env, Some(by), "POST", "/api/media", signed_for);
    req.headers_mut().insert(
        "content-type",
        format!("multipart/form-data; boundary={BOUNDARY}")
            .parse()
            .unwrap(),
    );
    let (parts, _) = req.into_parts();
    Request::from_parts(parts, body)
}

/// A small form to sign for.
fn small_form() -> Vec<u8> {
    form(&[file("file", "a.txt", "text/plain", b"hi")])
}

/// A body that never sends a byte.
fn never_arrives() -> Body {
    Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>())
}

#[tokio::test]
async fn uploads_far_past_two_mebibytes_are_accepted() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let big = vec![b'x'; 3 * 1024 * 1024];
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "big.bin", "application/octet-stream", &big)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["size"], big.len());
    assert_eq!(store.keys().len(), 1);
}

#[tokio::test]
async fn forged_and_remote_signers_are_refused_before_the_body_is_read() {
    let bob = remote("bob", "providerb.com");
    let env = env_with(EnvOptions {
        media_store: Some(Arc::new(MemoryStore::new())),
        remote: Some(StaticKeys::default().with(bob.id(), &bob.key_id, bob.key.verifying_key())),
        ..Default::default()
    })
    .await;
    // A local handle with no account, so no key: the signature cannot
    // verify. Its body never arrives, so only an answer that does not wait
    // for it comes back in time.
    let mallory = remote("mallory", "providera.com");
    for (by, expected) in [
        (&mallory, StatusCode::UNAUTHORIZED),
        (&bob, StatusCode::FORBIDDEN),
    ] {
        let req = signed_with_body(&env, by, small_form(), never_arrives());
        let (status, _, _) = tokio::time::timeout(Duration::from_secs(10), fetch(&env, req))
            .await
            .expect("answered without reading the body");
        assert_eq!(status, expected, "{}", by.actor);
    }
}

#[tokio::test]
async fn a_body_not_matching_its_signed_digest_is_400() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let other = form(&[file("file", "a.txt", "text/plain", b"not what was signed")]);
    let req = signed_with_body(&env, &alice, small_form(), Body::from(other));
    let (status, _, _) = fetch(&env, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(store.keys().is_empty());
}

/// A store whose first write waits until it is let go.
struct GatedStore {
    inner: MemoryStore,
    entered: Notify,
    release: Notify,
}

impl ObjectStore for GatedStore {
    fn put<'a>(&'a self, key: &'a str, body: Bytes, mime: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            self.inner.put(key, body, mime).await
        })
    }
    fn get<'a>(
        &'a self,
        key: &'a str,
        range: Option<std::ops::RangeInclusive<u64>>,
    ) -> StoreFuture<'a, Option<ObjectBody>> {
        self.inner.get(key, range)
    }
    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        self.inner.delete(key)
    }
}

#[tokio::test]
async fn the_budget_is_held_until_the_upload_is_answered() {
    let store = Arc::new(GatedStore {
        inner: MemoryStore::new(),
        entered: Notify::new(),
        release: Notify::new(),
    });
    // 4 KiB holds one ~1.2 KiB body (charged three times) at a time.
    let env = env_with(EnvOptions {
        media_store: Some(store.clone()),
        vars: vec![("MEDIA_BUFFER_BYTES", "4096".to_owned())],
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let parts = [file("file", "a.txt", "text/plain", &[b'x'; 1024])];
    let first = {
        let req = signed_with_body(&env, &alice, form(&parts), Body::from(form(&parts)));
        let app = env.app.clone();
        tokio::spawn(async move { app.oneshot(req).await.unwrap().status() })
    };
    // The handler is running, its body long since read.
    store.entered.notified().await;
    let (status, _) = upload(&env, Some(&alice), &parts).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    store.release.notify_one();
    assert_eq!(first.await.unwrap(), StatusCode::CREATED);
    // Answered: the budget is free again.
    let next = tokio::spawn({
        let store = store.clone();
        async move {
            store.entered.notified().await;
            store.release.notify_one();
        }
    });
    let (status, body) = upload(&env, Some(&alice), &parts).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    next.await.unwrap();
}

#[tokio::test]
async fn without_storage_an_upload_is_refused_before_its_body_is_read() {
    let env = common::accounts::env().await;
    let alice = local(&env, "alice").await;
    let req = signed_with_body(&env, &alice, small_form(), never_arrives());
    let (status, _, _) = tokio::time::timeout(Duration::from_secs(10), fetch(&env, req))
        .await
        .expect("answered without reading the body");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}
