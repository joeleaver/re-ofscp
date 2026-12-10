//! Avatars (§6.3), reaction images (§7.1) and closed channels as holders
//! of uploads (docs/decisions/0029 *Attachments in messages, avatars,
//! reactions* and *Revocation*). Message attachments and the sweeper's
//! guards are in tests/media_refs.rs.

mod common;

use axum::http::StatusCode;
use common::groups::local;
use common::media::{PNG_2X3, file, media_env, text, upload};
use common::media_refs::{
    HOUR, at, carrying, holders, id, png, removed, row, served, sweep_at, text_file,
};
use common::messages::{Chan, assert_problem, call, post, public_channel};
use serde_json::{Value, json};

const PROFILE: &str = "/api/me/profile";

fn avatar(url: Value) -> Option<Value> {
    Some(json!({ "avatar": url }))
}

fn url(att: &Value) -> Value {
    att["url"].clone()
}

async fn react(
    env: &common::accounts::Env,
    by: &common::groups::Party,
    chan: &Chan,
    m: &str,
    image: &Value,
) -> Value {
    let body = json!({ "image": image });
    let (s, r) = call(env, Some(by), "PUT", &chan.reaction(m, "pic"), Some(body)).await;
    assert!(s.is_success(), "{s} {r}");
    r
}

#[tokio::test]
async fn an_avatar_is_an_image_of_yours_uploaded_here() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let mine = png(&env, &alice, "me.png").await;
    let (s, profile) = call(&env, Some(&alice), "PATCH", PROFILE, avatar(url(&mine))).await;
    assert_eq!(s, StatusCode::OK, "{profile}");
    assert_eq!(profile["avatar"], url(&mine));
    assert_eq!(holders(&env, id(&mine)).await, ["a alice"]);

    // Refused, and nothing changes: a file that is not an image, someone
    // else's image, a URL on another host (never fetched), a remote
    // upload, a thumbnail's URL, an attachment URL nothing is served at.
    let notes = text_file(&env, &alice).await;
    let theirs = png(&env, &bob, "bob.png").await;
    let (_, remote) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "r.png", "image/png", PNG_2X3),
            text("target", "providerb.com"),
        ],
    )
    .await;
    let (_, with_thumb) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "clip.bin", "application/x-thing", b"\x00"),
            file("thumbnail", "poster.png", "image/png", PNG_2X3),
        ],
    )
    .await;
    let unserved = url(&mine)
        .as_str()
        .unwrap()
        .replace("/me.png", "/other.png");
    for bad in [
        url(&notes),
        url(&theirs),
        json!("https://cdn.example/a.png"),
        url(&remote),
        url(&with_thumb["thumbnail"]),
        json!(unserved),
    ] {
        let (s, p) = call(&env, Some(&alice), "PATCH", PROFILE, avatar(bad)).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }
    for att in [&notes, &theirs, &remote] {
        assert!(holders(&env, id(att)).await.is_empty());
    }
    let (_, me) = call(&env, Some(&alice), "GET", "/api/me", None).await;
    assert_eq!(me["profile"]["avatar"], url(&mine));

    // Kept past its pending day while it is the avatar.
    sweep_at(&env, 25 * HOUR).await;
    assert!(served(&env, &mine).await);
}

#[tokio::test]
async fn a_replaced_or_removed_avatar_is_swept() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let first = png(&env, &alice, "first.png").await;
    let second = png(&env, &alice, "second.png").await;
    let (s, _) = call(&env, Some(&alice), "PATCH", PROFILE, avatar(url(&first))).await;
    assert_eq!(s, StatusCode::OK);

    at(&env, 60);
    let (s, _) = call(&env, Some(&alice), "PATCH", PROFILE, avatar(url(&second))).await;
    assert_eq!(s, StatusCode::OK);
    // The old avatar was released now; its claim is stale in ten minutes.
    assert_eq!(row(&env, id(&first)).await.unwrap().sweep_at, at(&env, 60));
    assert_eq!(sweep_at(&env, 120).await.removed, 0);
    let swept = sweep_at(&env, 11 * 60).await;
    assert_eq!(swept.removed, 1);
    assert!(removed(&env, &first).await);
    assert!(served(&env, &second).await);

    // Setting the same avatar again changes nothing; removing it lets it go.
    let (s, _) = call(&env, Some(&alice), "PATCH", PROFILE, avatar(url(&second))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(holders(&env, id(&second)).await, ["a alice"]);
    let (s, profile) = call(&env, Some(&alice), "PATCH", PROFILE, avatar(Value::Null)).await;
    assert_eq!(s, StatusCode::OK, "{profile}");
    assert!(
        profile.get("avatar").is_none_or(Value::is_null),
        "{profile}"
    );
    let swept = sweep_at(&env, 30 * 60).await;
    assert_eq!(swept.removed, 1);
    assert!(removed(&env, &second).await);
}

#[tokio::test]
async fn a_reaction_holds_its_authors_image_until_it_is_removed() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = post(
        &env,
        &alice,
        &chan,
        json!({"content": {"mime": "text/plain", "text": "hi"}}),
    )
    .await;
    let img = png(&env, &alice, "pic.png").await;

    let r = react(&env, &alice, &chan, id(&m), &url(&img)).await;
    assert_eq!(r["image"], url(&img), "{r}");
    let held = holders(&env, id(&img)).await;
    assert_eq!(held.len(), 1);
    assert!(held[0].starts_with("r rct_"), "{held:?}");
    sweep_at(&env, 25 * HOUR).await;
    assert!(served(&env, &img).await);

    let now = 25 * HOUR + 60;
    at(&env, now);
    let (s, _) = call(
        &env,
        Some(&alice),
        "DELETE",
        &chan.reaction(id(&m), "pic"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let swept = sweep_at(&env, now + 60).await;
    assert_eq!(swept.removed, 1);
    assert!(removed(&env, &img).await);
}

#[tokio::test]
async fn someone_elses_image_is_only_a_url() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    let m = post(
        &env,
        &alice,
        &chan,
        json!({"content": {"mime": "text/plain", "text": "hi"}}),
    )
    .await;
    let bobs = png(&env, &bob, "bob.png").await;

    // §7.1 allows any https image; only the author's own upload is held.
    let r = react(&env, &alice, &chan, id(&m), &url(&bobs)).await;
    assert_eq!(r["image"], url(&bobs));
    assert!(holders(&env, id(&bobs)).await.is_empty());
    sweep_at(&env, 25 * HOUR).await;
    assert!(removed(&env, &bobs).await);
    // The reaction keeps the URL as given.
    let (s, page) = call(&env, None, "GET", &chan.reactions(id(&m)), None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(
        page.to_string().contains(url(&bobs).as_str().unwrap()),
        "{page}"
    );
}

#[tokio::test]
async fn a_tombstones_reactions_keep_their_images() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "att.png").await;
    let img = png(&env, &alice, "pic.png").await;
    let m = post(&env, &alice, &chan, carrying(&[&att])).await;
    react(&env, &alice, &chan, id(&m), &url(&img)).await;

    at(&env, 60);
    let (s, _) = call(&env, Some(&alice), "DELETE", &chan.message(id(&m)), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // The attachment goes with the message's body; the reaction stays
    // until the message is reaped, and holds its image.
    sweep_at(&env, 25 * HOUR).await;
    assert!(removed(&env, &att).await);
    assert!(served(&env, &img).await);
}

#[tokio::test]
async fn a_closed_channel_lets_its_uploads_go() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "att.png").await;
    let img = png(&env, &alice, "pic.png").await;
    let m = post(&env, &alice, &chan, carrying(&[&att])).await;
    react(&env, &alice, &chan, id(&m), &url(&img)).await;

    let now = at(&env, HOUR);
    let (s, p) = call(&env, Some(&alice), "DELETE", &chan.channel(), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{p}");
    // Nothing is released until the channel's rows are purged.
    assert_eq!(sweep_at(&env, HOUR).await.removed, 0);
    env.state.messages.sweep(now).await.unwrap();
    let swept = sweep_at(&env, HOUR).await;
    assert_eq!(swept.removed, 2);
    assert!(removed(&env, &att).await);
    assert!(removed(&env, &img).await);
}
