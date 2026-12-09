//! The operator's icon (§3.1 `provider.icon`; docs/decisions/0029
//! *Provider icon*): set through the admin API by uploading an image, held
//! as a reference to its upload (§5.8 *Revocation*), and served in
//! discovery only while media is stored.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::accounts::{Env, EnvOptions, env, env_with, restarted_with_media};
use common::admin::{Admin, Res, admin_with_role, audit, call, owner, request, send};
use common::media::{PNG_2X3, fetch, get};
use common::media_refs::{HOUR, holders, row, sweep_at, usage};
use common::{assert_valid, schema};
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::PROVIDER_OWNER;
use re_ofscp_server::media::store::MemoryStore;
use serde_json::Value;
use tower::ServiceExt as _;

const ICON: &str = "/api/admin/provider/icon";

/// A provider storing media, with `vars`.
async fn media_env(vars: &[(&'static str, &str)]) -> Env {
    env_with(EnvOptions {
        media_store: Some(Arc::new(MemoryStore::new())),
        vars: vars.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        ..Default::default()
    })
    .await
}

/// A PNG distinct from every other one this file makes: `PNG_2X3` with
/// `tag` appended (a decoder reads only the header).
fn png(tag: u8) -> Vec<u8> {
    let mut b = PNG_2X3.to_vec();
    b.push(tag);
    b
}

/// `PUT` the icon as `by`: `bytes` sent as `content_type`, with
/// `Content-Length` when `length` is set.
async fn put_with(env: &Env, by: &Admin, bytes: Vec<u8>, content_type: &str, length: bool) -> Res {
    let (mut parts, _) = request(Method::PUT, ICON, None, Some(by)).into_parts();
    parts
        .headers
        .insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    if length {
        parts
            .headers
            .insert(header::CONTENT_LENGTH, bytes.len().into());
    }
    send(env, Request::from_parts(parts, Body::from(bytes))).await
}

async fn put(env: &Env, by: &Admin, bytes: Vec<u8>) -> Res {
    put_with(env, by, bytes, "image/png", true).await
}

/// `PUT` an icon that must be accepted: its URL.
async fn set(env: &Env, by: &Admin, bytes: Vec<u8>) -> String {
    let res = put(env, by, bytes).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(res.json["icon"]["inDiscovery"], true, "{}", res.json);
    res.json["icon"]["url"].as_str().unwrap().to_owned()
}

/// The discovery document as anyone fetches it, and its `Cache-Control`.
async fn discovery(env: &Env) -> (Value, String) {
    let req = Request::get("/.well-known/ofscp-provider")
        .header("host", "providera.com")
        .body(Body::empty())
        .unwrap();
    let (status, headers, bytes) = fetch(env, req).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_valid(&schema("provider-discovery.json"), &doc);
    let cache = headers[header::CACHE_CONTROL].to_str().unwrap().to_owned();
    (doc, cache)
}

async fn discovery_icon(env: &Env) -> Value {
    discovery(env).await.0["provider"]
        .get("icon")
        .cloned()
        .unwrap_or(Value::Null)
}

/// The upload id of the stored icon.
async fn stored_upload(env: &Env) -> String {
    env.state
        .provider_icon
        .current()
        .await
        .unwrap()
        .expect("an icon")
        .upload_id
}

/// What fetching `url` answers.
async fn status_of(env: &Env, url: &str) -> StatusCode {
    get(env, "GET", url, &[]).await.0
}

#[tokio::test]
async fn an_icon_set_is_served_in_discovery_as_a_stable_provider_upload() {
    let env = media_env(&[]).await;
    let (before, cache) = discovery(&env).await;
    assert!(before["provider"].get("icon").is_none());
    assert_eq!(cache, "public, max-age=300, must-revalidate");
    let root = owner(&env).await;

    let url = set(&env, &root, png(1)).await;
    assert!(url.starts_with("https://providera.com/"), "{url}");
    // The next fetch has it.
    assert_eq!(discovery_icon(&env).await, url.as_str());
    let (status, headers, bytes) = get(&env, "GET", &url, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, png(1));
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");

    // The provider's own upload: local, live, stable, charged to no account.
    let id = stored_upload(&env).await;
    let up = row(&env, &id).await.unwrap();
    assert_eq!((up.uploader.as_str(), up.local), (PROVIDER_OWNER, true));
    let doc: Value = serde_json::from_str(&up.doc).unwrap();
    assert_eq!(doc["mime"], "image/png");
    assert!(doc.get("expiresAt").is_none(), "{doc}");
    assert_eq!(holders(&env, &id).await, ["p icon"]);
    assert!(usage(&env, PROVIDER_OWNER).await > 0);

    let res = call(&env, Method::GET, ICON, None, &root).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(res.json["media"], true);
    assert_eq!(res.json["icon"]["url"], url.as_str());
    assert_eq!(res.json["icon"]["setBy"], "root");

    // Kept past its pending day while the icon references it.
    sweep_at(&env, 25 * HOUR).await;
    assert_eq!(status_of(&env, &url).await, StatusCode::OK);
    assert_eq!(discovery_icon(&env).await, url.as_str());
}

#[tokio::test]
async fn the_icon_survives_a_restart() {
    let store = Arc::new(MemoryStore::new());
    let env = env_with(EnvOptions {
        media_store: Some(store.clone()),
        ..Default::default()
    })
    .await;
    let root = owner(&env).await;
    let url = set(&env, &root, png(40)).await;
    // A second process over the same database and store, as after a
    // restart: its first discovery fetch reads the stored icon.
    let after = restarted_with_media(&env, store).await;
    let req = Request::get("/.well-known/ofscp-provider")
        .header("host", "providera.com")
        .body(Body::empty())
        .unwrap();
    let res = re_ofscp_server::router(after).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cache = res.headers()[header::CACHE_CONTROL]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["provider"]["icon"], url.as_str());
    assert!(!cache.contains("no-cache"), "{cache}");
}

#[tokio::test]
async fn only_a_raster_image_is_an_icon() {
    let env = media_env(&[]).await;
    let root = owner(&env).await;
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec();
    for (bytes, ct) in [
        (b"not an image".to_vec(), "image/png"),
        (svg, "image/svg+xml"),
        (b"%PDF-1.7\n".to_vec(), "application/pdf"),
        (Vec::new(), "image/png"),
    ] {
        let res = put_with(&env, &root, bytes, ct, true).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{ct}: {}", res.json);
    }
    assert!(env.state.provider_icon.current().await.unwrap().is_none());
    assert_eq!(discovery_icon(&env).await, Value::Null);
    assert_eq!(usage(&env, PROVIDER_OWNER).await, 0);
}

#[tokio::test]
async fn an_icon_over_the_upload_limit_is_refused() {
    let env = media_env(&[("MEDIA_MAX_UPLOAD_BYTES", "64")]).await;
    let root = owner(&env).await;
    let mut big = png(1);
    big.resize(65, 0);
    for length in [true, false] {
        let res = put_with(&env, &root, big.clone(), "image/png", length).await;
        assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", res.json);
    }
    assert!(env.state.provider_icon.current().await.unwrap().is_none());
    // At the limit it is accepted.
    big.truncate(64);
    set(&env, &root, big).await;
}

#[tokio::test]
async fn replacing_the_icon_releases_the_old_upload_to_the_sweeper() {
    let env = media_env(&[]).await;
    let root = owner(&env).await;
    let first = set(&env, &root, png(1)).await;
    let first_id = stored_upload(&env).await;
    let second = set(&env, &root, png(2)).await;
    assert_ne!(first, second);
    assert_eq!(discovery_icon(&env).await, second.as_str());

    sweep_at(&env, 25 * HOUR).await;
    assert!(row(&env, &first_id).await.is_none());
    assert_eq!(status_of(&env, &first).await, StatusCode::NOT_FOUND);
    assert_eq!(status_of(&env, &second).await, StatusCode::OK);
    assert_eq!(discovery_icon(&env).await, second.as_str());
}

#[tokio::test]
async fn removing_the_icon_takes_it_out_of_discovery_and_frees_its_upload() {
    let env = media_env(&[]).await;
    let root = owner(&env).await;
    let url = set(&env, &root, png(1)).await;
    let id = stored_upload(&env).await;

    let res = call(&env, Method::DELETE, ICON, None, &root).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);
    assert_eq!(discovery_icon(&env).await, Value::Null);
    let res = call(&env, Method::GET, ICON, None, &root).await;
    assert!(res.json.get("icon").is_none(), "{}", res.json);
    // Removing none is no error.
    let res = call(&env, Method::DELETE, ICON, None, &root).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);

    sweep_at(&env, 25 * HOUR).await;
    assert!(row(&env, &id).await.is_none());
    assert_eq!(status_of(&env, &url).await, StatusCode::NOT_FOUND);
    assert_eq!(usage(&env, PROVIDER_OWNER).await, 0);
}

#[tokio::test]
async fn changing_the_icon_needs_the_owner_role_and_a_csrf_token() {
    let env = media_env(&[]).await;
    let root = owner(&env).await;
    let ops = admin_with_role(&env, &root, "ops", "operator").await;
    let viewer = admin_with_role(&env, &root, "viewer", "read_only").await;

    let res = call(&env, Method::GET, ICON, None, &viewer).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    for admin in [&ops, &viewer] {
        assert_eq!(put(&env, admin, png(1)).await.status, StatusCode::FORBIDDEN);
        let res = call(&env, Method::DELETE, ICON, None, admin).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
    }
    // The owner, without the session's CSRF token, or from another origin.
    let forged = Admin {
        csrf: "forged".to_owned(),
        ..root.clone()
    };
    assert_eq!(
        put(&env, &forged, png(1)).await.status,
        StatusCode::FORBIDDEN
    );
    let (mut parts, _) = request(Method::PUT, ICON, None, Some(&root)).into_parts();
    parts
        .headers
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    let res = send(&env, Request::from_parts(parts, Body::from(png(1)))).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    // Unsigned-in, nothing.
    let anon = Request::put(ICON)
        .header("host", "providera.com")
        .body(Body::from(png(1)))
        .unwrap();
    assert_eq!(send(&env, anon).await.status, StatusCode::UNAUTHORIZED);

    assert!(env.state.provider_icon.current().await.unwrap().is_none());
    assert_eq!(discovery_icon(&env).await, Value::Null);
    let entries = audit(&env, &root).await;
    let denied = |admin: &str, action: &str| {
        entries
            .iter()
            .any(|e| e["admin"] == admin && e["action"] == action && e["outcome"] == "denied")
    };
    assert!(denied("ops", "provider.icon_set"));
    assert!(denied("viewer", "provider.icon_remove"));
    assert!(denied("root", "csrf"));
}

#[tokio::test]
async fn every_change_is_audited_naming_the_admin() {
    let env = media_env(&[]).await;
    let root = owner(&env).await;
    set(&env, &root, png(1)).await;
    let id = stored_upload(&env).await;
    let res = call(&env, Method::DELETE, ICON, None, &root).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = put_with(&env, &root, b"not an image".to_vec(), "image/png", true).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    let entries = audit(&env, &root).await;
    let find = |action: &str, outcome: &str| {
        entries
            .iter()
            .find(|e| e["action"] == action && e["outcome"] == outcome)
            .cloned()
            .unwrap_or_else(|| panic!("no {action} {outcome} in {entries:#?}"))
    };
    let set = find("provider.icon_set", "ok");
    assert_eq!(set["admin"], "root");
    assert_eq!(set["target"], "icon");
    assert!(set["detail"].as_str().unwrap().contains(&id), "{set}");
    let removed = find("provider.icon_remove", "ok");
    assert!(
        removed["detail"].as_str().unwrap().contains(&id),
        "{removed}"
    );
    assert_eq!(find("provider.icon_set", "failed")["admin"], "root");
}

#[tokio::test]
async fn without_media_there_is_no_icon() {
    let env = env().await;
    // An icon stored while media was on.
    let q = Ql::new("ProviderIcon.create({ name: \"icon\", upload_id: \"att_x\", url: ")
        .str("https://providera.com/media/t/icon.png")
        .raw(", set_by: \"root\", set_at: ")
        .unix_seconds(0)
        .raw(" })");
    env.state.db.write_one_object(&q).await.unwrap();
    assert_eq!(discovery_icon(&env).await, Value::Null);

    let root = owner(&env).await;
    let res = call(&env, Method::GET, ICON, None, &root).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(res.json["media"], false);
    assert_eq!(res.json["icon"]["inDiscovery"], false, "{}", res.json);
    assert_eq!(put(&env, &root, png(1)).await.status, StatusCode::CONFLICT);
    // The leftover setting can still be cleared.
    let res = call(&env, Method::DELETE, ICON, None, &root).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.json);
    assert!(env.state.provider_icon.current().await.unwrap().is_none());
}
