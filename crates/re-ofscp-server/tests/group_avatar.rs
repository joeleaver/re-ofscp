//! Group avatars (§5.5 *Setting a group's avatar*; docs/decisions/0029
//! *Group avatars*): the checks on create and update, and the group as a
//! holder of its avatar's upload (§5.8 *Revocation*).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::accounts::{Env, EnvOptions, env_with};
use common::groups::{Party, env_with_remotes, join, local, remote};
use common::media::{PNG_2X3, file, text, upload};
use common::media_refs::{HOUR, holders, id, png, removed, served, sweep_at, text_file};
use common::messages::{assert_problem, call};
use common::{assert_valid, schema};
use re_ofscp_server::media::store::MemoryStore;
use re_ofscp_server::signing::StaticKeys;
use serde_json::{Value, json};

const REMOTE_URL: &str = "https://providerb.com/media/x/carol.png";

/// A provider with media whose remote-key resolver knows `remotes`.
async fn media_env_with(remotes: &[&Party]) -> Env {
    let mut keys = StaticKeys::default();
    for p in remotes {
        keys = keys.with(p.id(), &p.key_id, p.key.verifying_key());
    }
    env_with(EnvOptions {
        media_store: Some(Arc::new(MemoryStore::new())),
        remote: Some(keys),
        ..Default::default()
    })
    .await
}

fn url(att: &Value) -> Value {
    att["url"].clone()
}

fn path(g: &str) -> String {
    format!("/api/groups/{g}")
}

/// Create a public group as `owner` with `extra` fields: status and body.
async fn create(env: &Env, owner: &Party, extra: Value) -> (StatusCode, Value) {
    let mut body = json!({"name": "Guild", "tier": "public", "joinPolicy": "open"});
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    call(env, Some(owner), "POST", "/api/groups", Some(body)).await
}

async fn created(env: &Env, owner: &Party, extra: Value) -> String {
    let (s, g) = create(env, owner, extra).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    assert_valid(&schema("group.json"), &g);
    g["id"].as_str().unwrap().to_owned()
}

async fn patch(env: &Env, by: &Party, g: &str, body: Value) -> (StatusCode, Value) {
    call(env, Some(by), "PATCH", &path(g), Some(body)).await
}

/// The group as an anonymous viewer reads it.
async fn read(env: &Env, g: &str) -> Value {
    let (s, body) = call(env, None, "GET", &path(g), None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_valid(&schema("group.json"), &body);
    body
}

fn avatar_of(g: &Value) -> Value {
    g.get("avatar").cloned().unwrap_or(Value::Null)
}

#[tokio::test]
async fn an_avatar_is_set_on_create_and_on_update_and_returned() {
    let env = media_env_with(&[]).await;
    let alice = local(&env, "alice").await;
    let first = png(&env, &alice, "first.png").await;
    let (s, g) = create(&env, &alice, json!({"avatar": url(&first)})).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    assert_eq!(g["avatar"], url(&first));
    let gid = g["id"].as_str().unwrap().to_owned();
    assert_eq!(avatar_of(&read(&env, &gid).await), url(&first));
    assert_eq!(holders(&env, id(&first)).await, [format!("g {gid}")]);

    let second = png(&env, &alice, "second.png").await;
    let (s, g) = patch(&env, &alice, &gid, json!({"avatar": url(&second)})).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["avatar"], url(&second));
    let (s, signed) = call(&env, Some(&alice), "GET", &path(&gid), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(signed["avatar"], url(&second));
    assert_eq!(holders(&env, id(&second)).await, [format!("g {gid}")]);

    // Kept past its pending day while the group uses it.
    sweep_at(&env, 25 * HOUR).await;
    assert!(served(&env, &second).await);
    assert!(removed(&env, &first).await);
}

#[tokio::test]
async fn the_avatar_returned_is_no_change_even_from_another_manager() {
    let env = media_env_with(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let img = png(&env, &alice, "a.png").await;
    let gid = created(&env, &alice, json!({"avatar": url(&img)})).await;
    join(&env, &gid, &bob, "admin").await;

    // Bob sends the group back as he read it, renamed: alice's upload is
    // not checked against him.
    let mut back = read(&env, &gid).await;
    back["name"] = json!("Renamed");
    let body = json!({"name": back["name"], "avatar": back["avatar"]});
    let (s, g) = patch(&env, &bob, &gid, body).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(
        (g["name"].clone(), g["avatar"].clone()),
        (json!("Renamed"), url(&img))
    );
    // As a change, the same upload is refused him.
    let (s, p) = patch(&env, &bob, &gid, json!({"avatar": Value::Null})).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let (s, p) = patch(&env, &bob, &gid, json!({"avatar": url(&img)})).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
}

#[tokio::test]
async fn null_clears_the_avatar() {
    let env = media_env_with(&[]).await;
    let alice = local(&env, "alice").await;
    let img = png(&env, &alice, "a.png").await;
    let gid = created(&env, &alice, json!({"avatar": url(&img)})).await;
    let (s, g) = patch(&env, &alice, &gid, json!({"avatar": Value::Null})).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert!(g.get("avatar").is_none(), "{g}");
    assert!(read(&env, &gid).await.get("avatar").is_none());
}

#[tokio::test]
async fn a_refused_avatar_changes_nothing() {
    let env = media_env_with(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let mine = png(&env, &alice, "mine.png").await;
    let gid = created(&env, &alice, json!({"avatar": url(&mine)})).await;
    let notes = text_file(&env, &alice).await;
    let theirs = png(&env, &bob, "bob.png").await;
    let (_, remote_upload) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "r.png", "image/png", PNG_2X3),
            text("target", "providerb.com"),
        ],
    )
    .await;
    let plain = url(&mine).as_str().unwrap().replace("https://", "http://");
    for bad in [
        json!(plain),
        json!("not a url"),
        url(&theirs),
        url(&notes),
        url(&remote_upload),
        json!("https://cdn.example/a.png"),
    ] {
        let body = json!({"name": "Changed", "avatar": bad});
        let (s, p) = patch(&env, &alice, &gid, body).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
        let (s, p) = create(&env, &alice, json!({"avatar": bad})).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }
    let g = read(&env, &gid).await;
    assert_eq!(
        (g["name"].clone(), avatar_of(&g)),
        (json!("Guild"), url(&mine))
    );
    for att in [&notes, &theirs, &remote_upload] {
        assert!(holders(&env, id(att)).await.is_empty());
    }
}

#[tokio::test]
async fn only_a_manager_sets_the_avatar() {
    let env = media_env_with(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let gid = created(&env, &alice, json!({})).await;
    join(&env, &gid, &bob, "member").await;
    let img = png(&env, &bob, "b.png").await;
    let (s, p) = patch(&env, &bob, &gid, json!({"avatar": url(&img)})).await;
    assert_problem(s, StatusCode::FORBIDDEN, &p);
    assert!(holders(&env, id(&img)).await.is_empty());
    assert!(read(&env, &gid).await.get("avatar").is_none());
}

#[tokio::test]
async fn a_remote_manager_may_set_a_url_on_another_origin_only() {
    let carol = remote("carol", "providerb.com");
    let env = media_env_with(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let mine = png(&env, &alice, "mine.png").await;
    let gid = created(&env, &alice, json!({})).await;
    join(&env, &gid, &carol, "admin").await;
    // Stored as given, and never fetched (nothing here could answer it).
    let (s, g) = patch(&env, &carol, &gid, json!({"avatar": REMOTE_URL})).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["avatar"], json!(REMOTE_URL));
    assert_eq!(avatar_of(&read(&env, &gid).await), json!(REMOTE_URL));
    // An upload hosted here is someone else's: the MUST refuses it, and so
    // is any other URL on this provider's media origin.
    let thumbish = url(&mine)
        .as_str()
        .unwrap()
        .replace("/mine.png", "/other.png");
    for bad in [url(&mine), json!(thumbish)] {
        let (s, p) = patch(&env, &carol, &gid, json!({"avatar": bad})).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }
    assert!(holders(&env, id(&mine)).await.is_empty());
    assert_eq!(avatar_of(&read(&env, &gid).await), json!(REMOTE_URL));
}

/// `u` (`https://{host}{path}`) as a URL parser would rewrite it: an
/// uppercase host or scheme, the default port, spaces around it, a tab or
/// newline inside. None of these is canonical.
fn rewritten(u: &str) -> Vec<String> {
    let rest = u.strip_prefix("https://").unwrap();
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let (h1, h2) = host.split_at(1);
    vec![
        format!("https://{}{path}", host.to_uppercase()),
        format!("https://{host}:443{path}"),
        format!("HTTPS://{rest}"),
        format!(" {u}"),
        format!("{u} "),
        format!("https://{h1}\t{h2}{path}"),
        format!("https://{host}\n{path}"),
    ]
}

/// Every other spelling of hosted URL `u`: [`rewritten`], and canonical
/// ones that still name this provider's media (a trailing dot on the host,
/// userinfo, a percent-encoded path).
fn spellings(u: &str) -> Vec<String> {
    let rest = u.strip_prefix("https://").unwrap();
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let mut all = rewritten(u);
    all.extend([
        format!("https://{host}.{path}"),
        format!("https://carol@{host}{path}"),
        format!("https://{host}{}", path.replacen("/media/", "/%6Dedia/", 1)),
    ]);
    all
}

#[tokio::test]
async fn no_spelling_of_anothers_upload_passes_for_a_url_not_hosted_here() {
    let carol = remote("carol", "providerb.com");
    let env = media_env_with(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let mine = png(&env, &alice, "mine.png").await;
    let gid = created(&env, &alice, json!({})).await;
    join(&env, &gid, &carol, "admin").await;
    let (s, g) = patch(&env, &carol, &gid, json!({"avatar": REMOTE_URL})).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    for bad in spellings(url(&mine).as_str().unwrap()) {
        let body = json!({"name": "Changed", "avatar": bad});
        let (s, p) = patch(&env, &carol, &gid, body).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }
    let g = read(&env, &gid).await;
    assert_eq!(
        (g["name"].clone(), avatar_of(&g)),
        (json!("Guild"), json!(REMOTE_URL))
    );
    assert!(holders(&env, id(&mine)).await.is_empty());
}

#[tokio::test]
async fn a_remote_url_must_be_canonical_and_bounded() {
    let carol = remote("carol", "providerb.com");
    let env = media_env_with(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let gid = created(&env, &alice, json!({})).await;
    join(&env, &gid, &carol, "admin").await;
    let prefix = "https://cdn.example/";
    let longest = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
    let (s, g) = patch(&env, &carol, &gid, json!({"avatar": longest})).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    let too_long = format!("{longest}a");
    let mut bad = rewritten("https://cdn.example/a.png");
    bad.push(too_long);
    for bad in bad {
        let body = json!({"name": "Changed", "avatar": bad});
        let (s, p) = patch(&env, &carol, &gid, body).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }
    let g = read(&env, &gid).await;
    assert_eq!(
        (g["name"].clone(), avatar_of(&g)),
        (json!("Guild"), json!(longest))
    );
}

#[tokio::test]
async fn without_media_only_a_remote_manager_sets_an_avatar() {
    let carol = remote("carol", "providerb.com");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let (s, p) = create(&env, &alice, json!({"avatar": REMOTE_URL})).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
    let gid = created(&env, &alice, json!({})).await;
    let (s, p) = patch(&env, &alice, &gid, json!({"avatar": REMOTE_URL})).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
    join(&env, &gid, &carol, "admin").await;
    let (s, g) = patch(&env, &carol, &gid, json!({"avatar": REMOTE_URL})).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    // Alice may send it back unchanged with another edit.
    let body = json!({"description": "d", "avatar": REMOTE_URL});
    let (s, g) = patch(&env, &alice, &gid, body).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["avatar"], json!(REMOTE_URL));
}

#[tokio::test]
async fn a_former_avatar_is_swept_after_a_change_a_clear_and_a_delete() {
    let env = media_env_with(&[]).await;
    let alice = local(&env, "alice").await;
    let first = png(&env, &alice, "first.png").await;
    let second = png(&env, &alice, "second.png").await;
    let third = png(&env, &alice, "third.png").await;
    let gid = created(&env, &alice, json!({"avatar": url(&first)})).await;
    let other = created(&env, &alice, json!({"avatar": url(&third)})).await;

    // A change: the old upload goes once its claim is stale, the new stays.
    let (s, _) = patch(&env, &alice, &gid, json!({"avatar": url(&second)})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(sweep_at(&env, 60).await.removed, 0);
    assert_eq!(sweep_at(&env, 11 * 60).await.removed, 1);
    assert!(removed(&env, &first).await);
    assert!(served(&env, &second).await);

    // A clear.
    let (s, _) = patch(&env, &alice, &gid, json!({"avatar": Value::Null})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(sweep_at(&env, 30 * 60).await.removed, 1);
    assert!(removed(&env, &second).await);

    // A deletion; the other group's avatar is kept past its pending day.
    let (s, _) = call(&env, Some(&alice), "DELETE", &path(&other), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(sweep_at(&env, 31 * 60).await.removed, 1);
    assert!(removed(&env, &third).await);

    let kept = png(&env, &alice, "kept.png").await;
    let (s, _) = patch(&env, &alice, &gid, json!({"avatar": url(&kept)})).await;
    assert_eq!(s, StatusCode::OK);
    sweep_at(&env, 26 * HOUR).await;
    assert!(served(&env, &kept).await);
}
