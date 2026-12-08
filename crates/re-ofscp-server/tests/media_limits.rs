//! What large upload bodies cost, and who can make the provider pay it
//! (§5.8 `POST /api/media`; docs/decisions/0029 *Large signed bodies*).

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use common::accounts::{Env, EnvOptions, env_with};
use common::groups::{Party, local, remote};
use common::media::{BOUNDARY, Part, fetch, file, form, media_env, upload};
use re_ofscp_server::media::store::{MemoryStore, ObjectBody, ObjectStore, StoreFuture};
use re_ofscp_server::signing::StaticKeys;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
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

/// A store whose writes each wait for a permit from `release`, announcing
/// themselves on `entered` first.
struct GatedStore {
    inner: MemoryStore,
    entered: Semaphore,
    release: Semaphore,
}

impl GatedStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryStore::new(),
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
        })
    }

    /// Wait until a write has begun.
    async fn wait_entered(&self) {
        self.entered.acquire().await.unwrap().forget();
    }
}

impl ObjectStore for GatedStore {
    fn put<'a>(&'a self, key: &'a str, body: Bytes, mime: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.entered.add_permits(1);
            self.release.acquire().await.unwrap().forget();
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

/// A provider storing in `store`, with `vars`.
async fn gated_env(store: &Arc<GatedStore>, vars: &[(&'static str, &str)]) -> Env {
    env_with(EnvOptions {
        media_store: Some(store.clone()),
        vars: vars.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        ..Default::default()
    })
    .await
}

/// Send an upload of `parts` by `by` in the background.
fn spawn_upload(env: &Env, by: &Party, parts: &[Part]) -> JoinHandle<StatusCode> {
    let body = form(parts);
    let req = signed_with_body(env, by, body.clone(), Body::from(body));
    let app = env.app.clone();
    tokio::spawn(async move { app.oneshot(req).await.unwrap().status() })
}

/// 4 KiB of budget holds one ~1.2 KiB body (charged three times) at a time.
const ONE_BODY: (&str, &str) = ("MEDIA_BUFFER_BYTES", "4096");

fn kib_file() -> [Part; 1] {
    [file("file", "a.txt", "text/plain", &[b'x'; 1024])]
}

#[tokio::test]
async fn the_budget_is_held_until_the_upload_is_answered() {
    let store = GatedStore::new();
    let env = gated_env(&store, &[ONE_BODY]).await;
    let alice = local(&env, "alice").await;
    let first = spawn_upload(&env, &alice, &kib_file());
    // The handler is running, its body long since read.
    store.wait_entered().await;
    let (status, _) = upload(&env, Some(&alice), &kib_file()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    store.release.add_permits(1);
    assert_eq!(first.await.unwrap(), StatusCode::CREATED);
    // Answered: the budget is free again.
    store.release.add_permits(1);
    let (status, body) = upload(&env, Some(&alice), &kib_file()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn a_client_that_goes_away_leaves_the_budget_held_until_the_upload_ends() {
    let store = GatedStore::new();
    let env = gated_env(&store, &[ONE_BODY]).await;
    let alice = local(&env, "alice").await;
    let first = spawn_upload(&env, &alice, &kib_file());
    store.wait_entered().await;
    // The client disconnects: its request future is dropped.
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let (status, _) = upload(&env, Some(&alice), &kib_file()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // The upload finishes on its own and gives the budget back.
    store.release.add_permits(2);
    let mut status = StatusCode::SERVICE_UNAVAILABLE;
    for _ in 0..100 {
        (status, _) = upload(&env, Some(&alice), &kib_file()).await;
        if status != StatusCode::SERVICE_UNAVAILABLE {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status, StatusCode::CREATED);
    // The abandoned upload itself was stored, not left half-done.
    assert_eq!(store.inner.keys().len(), 2);
}

#[tokio::test]
async fn an_account_has_two_uploads_in_flight_at_most() {
    let store = GatedStore::new();
    let env = gated_env(&store, &[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let first = spawn_upload(&env, &alice, &kib_file());
    let second = spawn_upload(&env, &alice, &kib_file());
    store.wait_entered().await;
    store.wait_entered().await;
    let req = {
        let body = form(&kib_file());
        signed_with_body(&env, &alice, body.clone(), Body::from(body))
    };
    let (status, headers, _) = fetch(&env, req).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    // Someone else is not held up.
    let other = spawn_upload(&env, &bob, &kib_file());
    store.wait_entered().await;
    store.release.add_permits(3);
    for task in [first, second, other] {
        assert_eq!(task.await.unwrap(), StatusCode::CREATED);
    }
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
