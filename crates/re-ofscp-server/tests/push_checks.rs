//! What is checked before every attempt at a push (spec §10.3;
//! docs/decisions/0024): a push is queued or has failed once, something
//! changes, and it is not sent. On a real rhypedb-server.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::groups::Party;
use common::harness::SIGNED_AT;
use common::members::kick;
use common::messages::{call, text};
use common::notifications::set;
use common::push::{Browser, PushCast, mention, quick, subscriptions, until, until_subscriptions};
use common::remote_peer::Reply;
use common::ws::{Client, denying, serve};
use re_ofscp_server::accounts::store::status;
use re_ofscp_server::push::Pace;
use re_ofscp_server::push::queue::Limits;
use serde_json::json;

/// What happens to a push already queued when `change` takes away a reason
/// to send it: nothing is sent.
async fn queued_then(change: impl AsyncFnOnce(&PushCast, &str)) -> PushCast {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let hold = p.push().hold();
    let m = mention(&p, "secret words").await;
    assert_eq!(p.push().unfinished(), 1);
    change(&p, &m).await;
    drop(hold);
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());
    p
}

#[tokio::test]
async fn queued_then_kicked() {
    queued_then(async |p, _| {
        let s = kick(
            &p.cast.env,
            &p.cast.alice,
            &p.cast.chan.g,
            &p.cast.bob.actor,
        )
        .await;
        assert!(s.is_success(), "{s}");
    })
    .await;
}

#[tokio::test]
async fn queued_then_the_channel_is_closed_to_them() {
    queued_then(async |p, _| {
        let path = p.cast.chan.channel();
        let body = json!({"type": "text", "permissions": {"view": ["admin"]}});
        let (s, b) = call(&p.cast.env, Some(&p.cast.alice), "PATCH", &path, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    })
    .await;
}

#[tokio::test]
async fn queued_then_connected() {
    let p = PushCast::new().await;
    let (env, bob) = (&p.cast.env, &p.cast.bob);
    let browser = p.browser(bob, "/sub/a").await;
    let hold = p.push().hold();
    mention(&p, "hi").await;
    let mut ws = Client::connect(serve(env.app.clone()).await, "192.0.2.9").await;
    ws.authenticate(
        &bob.actor,
        &bob.key_id,
        &bob.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    drop(hold);
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());
}

#[tokio::test]
async fn queued_then_deleted() {
    queued_then(async |p, m| {
        let path = p.cast.chan.message(m);
        let (s, b) = call(&p.cast.env, Some(&p.cast.alice), "DELETE", &path, None).await;
        assert!(s.is_success(), "{s} {b}");
    })
    .await;
}

#[tokio::test]
async fn queued_then_the_channel_is_deleted() {
    queued_then(async |p, _| {
        let path = p.cast.chan.channel();
        let (s, b) = call(&p.cast.env, Some(&p.cast.alice), "DELETE", &path, None).await;
        assert!(s.is_success(), "{s} {b}");
    })
    .await;
}

#[tokio::test]
async fn queued_then_muted() {
    queued_then(async |p, _| {
        set(&p.cast.env, &p.cast.bob, "group", &p.cast.chan.g, "none").await;
    })
    .await;
}

#[tokio::test]
async fn queued_then_the_account_is_disabled() {
    queued_then(async |p, _| {
        let store = &p.cast.env.state.accounts.store;
        let bob = store.find_user("bob").await.unwrap().unwrap();
        store.set_status(&bob, status::DISABLED).await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn queued_then_unsubscribed() {
    queued_then(async |p, _| {
        Browser::new(&p.peer.authority().to_string(), "/sub/a")
            .unsubscribe(&p.cast.env, &p.cast.bob)
            .await;
    })
    .await;
}

#[tokio::test]
async fn queued_then_rebound_to_another_user() {
    let p = queued_then(async |p, _| {
        Browser::new(&p.peer.authority().to_string(), "/sub/a")
            .subscribe(&p.cast.env, &p.cast.carol)
            .await;
    })
    .await;
    // Nor do bob's later ones reach it.
    mention(&p, "more").await;
    p.flush().await;
    assert_eq!(p.peer.hits("/sub/a"), 0);
}

/// Bob signs in on another device: bob, with its key.
async fn second_device(p: &PushCast) -> Party {
    let store = &p.cast.env.state.accounts.store;
    let bob = store.find_user("bob").await.unwrap().unwrap();
    let key = common::harness::new_key();
    let public = B64.encode(key.verifying_key().to_bytes());
    let device = store
        .add_device_key(
            &bob,
            &public,
            "Ed25519",
            "Phone",
            SIGNED_AT.unix_timestamp(),
        )
        .await
        .unwrap();
    Party {
        actor: p.cast.bob.actor.clone(),
        key,
        key_id: device.key_id,
    }
}

async fn revoke(p: &PushCast, by: &Party, key_id: &str) {
    let path = format!("/api/auth/device-keys/{key_id}");
    let (s, b) = call(&p.cast.env, Some(by), "DELETE", &path, None).await;
    assert!(s.is_success(), "{s} {b}");
}

#[tokio::test]
async fn queued_then_the_device_key_is_revoked() {
    let p = PushCast::new().await;
    let phone = second_device(&p).await;
    let lost = p.browser(&p.cast.bob, "/sub/a").await;
    let kept = p.browser(&phone, "/sub/b").await;
    let hold = p.push().hold();
    mention(&p, "hi").await;
    revoke(&p, &phone, &p.cast.bob.key_id).await;
    drop(hold);
    p.flush().await;
    assert!(lost.received(&p.peer).is_empty());
    assert_eq!(kept.payloads(&p.peer).len(), 1);
    until_subscriptions(&p, 1).await;
}

/// The listener that deletes a revoked key's rows is not what stops pushes:
/// here the key is revoked where no listener hears of it.
#[tokio::test]
async fn a_row_left_by_a_revoked_key_is_not_sent_to_and_is_deleted() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let now = SIGNED_AT.unix_timestamp();
    let store = &p.cast.env.state.accounts.store;
    assert!(
        store
            .revoke_key("bob", &p.cast.bob.key_id, now)
            .await
            .unwrap()
    );
    mention(&p, "hi").await;
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());
    assert_eq!(subscriptions(&p).await, 0);
}

#[tokio::test]
async fn revoking_a_key_deletes_its_subscriptions() {
    let p = PushCast::new().await;
    let phone = second_device(&p).await;
    p.browser(&p.cast.bob, "/sub/a").await;
    p.browser(&phone, "/sub/b").await;
    p.browser(&p.cast.carol, "/sub/c").await;
    revoke(&p, &phone, &p.cast.bob.key_id).await;
    until_subscriptions(&p, 2).await;
}

#[tokio::test]
async fn subscribing_again_moves_a_subscription_to_the_new_key() {
    let p = PushCast::new().await;
    let phone = second_device(&p).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    browser.subscribe(&p.cast.env, &phone).await;
    revoke(&p, &phone, &p.cast.bob.key_id).await;
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(browser.payloads(&p.peer).len(), 1);
    assert_eq!(subscriptions(&p).await, 1);
}

#[tokio::test]
async fn queued_then_denied_by_policy() {
    let p = queued_then(async |p, _| {
        let policy = p.cast.env.state.federation.policy();
        policy.install(denying(&p.peer.authority()));
    })
    .await;
    // The subscription is kept, and works once the host is permitted again.
    let policy = p.cast.env.state.federation.policy();
    policy.install(Default::default());
    mention(&p, "again").await;
    p.flush().await;
    assert_eq!(p.peer.hits("/sub/a"), 1);
}

#[tokio::test]
async fn queued_then_edited_previews_the_text_as_it_is() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let hold = p.push().hold();
    let m = mention(&p, "the old words").await;
    let path = p.cast.chan.message(&m);
    let (s, b) = call(
        &p.cast.env,
        Some(&p.cast.alice),
        "PATCH",
        &path,
        Some(text("the new words")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    drop(hold);
    p.flush().await;
    let got = browser.payloads(&p.peer);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["body"], "the new words");
}

/// Access lost while a retry waits: the retry is not made.
/// A push to bob fails once, `change` happens, and the retry is not sent.
async fn failed_then(change: impl AsyncFnOnce(&PushCast, &Browser)) {
    let pace = Pace {
        retry_delay: Duration::from_millis(1500),
        ..quick()
    };
    let p = PushCast::with(pace, Limits::default()).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    p.peer.set("/sub/a", Reply::new(503, ""));
    mention(&p, "secret words").await;
    until("the first attempt", || {
        !browser.received(&p.peer).is_empty()
    })
    .await;
    change(&p, &browser).await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
}

#[tokio::test]
async fn failed_then_kicked() {
    failed_then(async |p, _| {
        let (env, by, g) = (&p.cast.env, &p.cast.alice, &p.cast.chan.g);
        let s = kick(env, by, g, &p.cast.bob.actor).await;
        assert!(s.is_success(), "{s}");
    })
    .await;
}

#[tokio::test]
async fn failed_then_rebound_to_another_user() {
    failed_then(async |p, browser| {
        browser.subscribe(&p.cast.env, &p.cast.carol).await;
    })
    .await;
}

#[tokio::test]
async fn failed_then_unsubscribed() {
    failed_then(async |p, browser| browser.unsubscribe(&p.cast.env, &p.cast.bob).await).await;
}

#[tokio::test]
async fn failed_then_the_device_key_is_revoked() {
    failed_then(async |p, _| {
        let store = &p.cast.env.state.accounts.store;
        let now = SIGNED_AT.unix_timestamp();
        assert!(
            store
                .revoke_key("bob", &p.cast.bob.key_id, now)
                .await
                .unwrap()
        );
    })
    .await;
}
