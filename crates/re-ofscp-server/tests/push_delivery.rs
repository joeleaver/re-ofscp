//! Delivering pushes (spec §10.3; docs/decisions/0024), on a real
//! rhypedb-server and to a local https push service.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::groups::{Party, id};
use common::harness::SIGNED_AT;
use common::members::kick;
use common::messages::{call, post, text};
use common::notifications::{entries, feed, set};
use common::push::{Browser, PUBLIC_KEY, PushCast, quick};
use common::remote_peer::{RemotePeer, Reply};
use common::ws::{Client, denying, serve};
use re_ofscp_server::accounts::store::status;
use re_ofscp_server::push::queue::Limits;
use re_ofscp_server::push::{DRAINERS, Pace};
use serde_json::{Value, json};

/// Alice mentions bob, saying `words`; the message's id.
async fn mention(p: &PushCast, words: &str) -> String {
    let body = text(&format!("@bob@providera.com {words}"));
    id(&post(&p.cast.env, &p.cast.alice, &p.cast.chan, body).await)
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out: {what}");
}

async fn subscriptions(p: &PushCast) -> usize {
    let q = re_ofscp_server::db::Ql::new("PushSubscription.limit(100)");
    p.cast.env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

async fn until_subscriptions(p: &PushCast, n: usize) {
    for _ in 0..500 {
        if subscriptions(p).await == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {n} subscriptions");
}

fn advance(p: &PushCast, secs: i64) {
    p.cast
        .env
        .clock
        .set(SIGNED_AT + time::Duration::seconds(secs));
}

#[tokio::test]
async fn an_entry_is_pushed_to_every_browser_as_the_spec_says() {
    let p = PushCast::new().await;
    let (env, bob) = (&p.cast.env, &p.cast.bob);
    let one = p.browser(bob, "/sub/one").await;
    let two = p.browser(bob, "/sub/two?x=y").await;
    let carols = p.browser(&p.cast.carol, "/sub/carol").await;
    let m = mention(&p, "look at this").await;
    p.flush().await;
    let want = json!({
        "title": "New mention from alice",
        "body": "@bob@providera.com look at this",
        "tag": format!("chan:{}", p.cast.chan.g),
        "data": {
            "type": "mention",
            "groupId": p.cast.chan.g,
            "channelId": p.cast.chan.c,
            "messageId": m,
        },
    });
    assert_eq!(one.payloads(&p.peer), [want]);
    assert!(carols.received(&p.peer).is_empty());
    let push = &one.received(&p.peer)[0];
    assert_eq!(push.method, "POST");
    assert_eq!(push.headers["content-encoding"], "aes128gcm");
    assert_eq!(push.headers["ttl"], "86400");
    assert_eq!(push.headers["urgency"], "high");
    assert!(push.body.len() <= 4096);
    let (_, key) = call(env, None, "GET", PUBLIC_KEY, None).await;
    let auth = push.headers["authorization"].to_str().unwrap();
    assert!(auth.starts_with("vapid t="), "{auth}");
    assert!(auth.ends_with(&format!(", k={}", key["publicKey"].as_str().unwrap())));
    // The other browser's (its path is matched without its query).
    assert_eq!(p.peer.hits("/sub/two"), 1);
    assert_eq!(two.received(&p.peer).len(), 0);
}

#[tokio::test]
async fn replies_and_all_mode_messages_are_pushed() {
    let p = PushCast::new().await;
    let (env, bob) = (&p.cast.env, &p.cast.bob);
    let browser = p.browser(bob, "/sub/a").await;
    let parent = id(&post(env, bob, &p.cast.chan, text("mine")).await);
    let reply = common::messages::reply("an answer", &parent);
    post(env, &p.cast.alice, &p.cast.chan, reply).await;
    set(env, bob, "channel", &p.cast.chan.c, "all").await;
    post(env, &p.cast.carol, &p.cast.chan, text("for all")).await;
    p.flush().await;
    let got = browser.payloads(&p.peer);
    let shown: Vec<_> = got
        .iter()
        .map(|g| (g["title"].as_str().unwrap(), g["body"].as_str().unwrap()))
        .collect();
    assert_eq!(
        shown,
        [
            ("New reply from alice", "an answer"),
            ("New message from carol", "for all")
        ]
    );
    assert_eq!(browser.received(&p.peer)[1].headers["urgency"], "normal");
}

#[tokio::test]
async fn a_long_body_is_a_short_preview() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    mention(&p, &"long ".repeat(400)).await;
    p.flush().await;
    let body = browser.payloads(&p.peer)[0]["body"].clone();
    let body = body.as_str().unwrap();
    assert!(body.chars().count() <= 120 && body.ends_with('…'), "{body}");
}

#[tokio::test]
async fn a_connected_user_gets_no_push() {
    let p = PushCast::new().await;
    let (env, bob) = (&p.cast.env, &p.cast.bob);
    let browser = p.browser(bob, "/sub/a").await;
    let addr = serve(env.app.clone()).await;
    let mut ws = Client::connect(addr, "192.0.2.9").await;
    ws.authenticate(
        &bob.actor,
        &bob.key_id,
        &bob.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    let first = mention(&p, "one").await;
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());
    drop(ws);
    let hub = env.state.ws.clone();
    let actor = bob.id();
    until("bob is offline", || {
        use re_ofscp_server::privacy::Liveness as _;
        !hub.is_connected(&actor)
    })
    .await;
    let second = mention(&p, "two").await;
    p.flush().await;
    let got = browser.payloads(&p.peer);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["data"]["messageId"], json!(second));
    assert_eq!(entries(&feed(env, bob, "").await).len(), 2, "{first}");
}

#[tokio::test]
async fn a_user_with_mode_none_gets_no_push() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    set(&p.cast.env, &p.cast.bob, "channel", &p.cast.chan.c, "none").await;
    mention(&p, "quiet").await;
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());
}

/// What happens to a push already queued when `change` takes away a reason
/// to send it: nothing is sent.
async fn queued_then(change: impl AsyncFnOnce(&PushCast, &str)) -> PushCast {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let hold = p.push().hold();
    let m = mention(&p, "secret words").await;
    assert_eq!(p.push().queue().unfinished(), 1);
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
#[tokio::test]
async fn every_attempt_checks_again() {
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
    let s = kick(
        &p.cast.env,
        &p.cast.alice,
        &p.cast.chan.g,
        &p.cast.bob.actor,
    )
    .await;
    assert!(s.is_success(), "{s}");
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
}

#[tokio::test]
async fn a_dead_subscription_is_deleted() {
    let p = PushCast::new().await;
    for status in [404, 410] {
        p.browser(&p.cast.bob, "/sub/a").await;
        p.peer.set("/sub/a", Reply::new(status, ""));
        assert_eq!(subscriptions(&p).await, 1);
        mention(&p, "hi").await;
        p.flush().await;
        assert_eq!(subscriptions(&p).await, 0, "{status}");
    }
    assert_eq!(p.peer.hits("/sub/a"), 2, "nor is it tried again");
}

/// A 410 about an older subscription must not delete the newer one that
/// replaced it, nor one that is another user's now.
#[tokio::test]
async fn a_late_410_spares_a_subscription_made_meanwhile() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let slow = Reply::new(410, "").delayed(Duration::from_millis(1500));
    p.peer.set("/sub/a", slow);
    mention(&p, "hi").await;
    until("the push arrives", || !browser.received(&p.peer).is_empty()).await;
    browser.subscribe(&p.cast.env, &p.cast.carol).await;
    p.flush().await;
    assert_eq!(subscriptions(&p).await, 1);
}

#[tokio::test]
async fn failures_are_retried_then_left_alone_for_a_while() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let sent = || browser.received(&p.peer).len();
    p.peer.set("/sub/a", Reply::new(503, ""));
    mention(&p, "one").await;
    p.flush().await;
    assert_eq!(sent(), 3, "three attempts");
    assert_eq!(subscriptions(&p).await, 1);
    // Left alone for 30 s...
    p.peer.set("/sub/a", Reply::new(201, ""));
    mention(&p, "two").await;
    p.flush().await;
    assert_eq!(sent(), 3);
    // ...and working again after.
    advance(&p, 31);
    mention(&p, "three").await;
    p.flush().await;
    assert_eq!(sent(), 4);
    let last = browser.payloads(&p.peer).pop().unwrap();
    assert_eq!(last["body"], "@bob@providera.com three");
    // A service that says when to come back is not tried before.
    let busy = Reply::new(429, "").header("retry-after", "120");
    p.peer.set("/sub/a", busy);
    mention(&p, "four").await;
    p.flush().await;
    assert_eq!(sent(), 5, "no hurried retry");
    advance(&p, 100);
    mention(&p, "five").await;
    p.flush().await;
    assert_eq!(sent(), 5);
    advance(&p, 160);
    p.peer.set("/sub/a", Reply::new(201, ""));
    mention(&p, "six").await;
    p.flush().await;
    assert_eq!(sent(), 6);
}

#[tokio::test]
async fn a_refusal_is_not_retried() {
    let p = PushCast::new().await;
    for (i, status) in [400, 401, 403, 413].into_iter().enumerate() {
        let path = format!("/sub/{i}");
        let browser = p.browser(&p.cast.bob, &path).await;
        p.peer.set(&path, Reply::new(status, "no"));
        mention(&p, "hi").await;
        p.flush().await;
        assert_eq!(browser.received(&p.peer).len(), 1, "{status}");
    }
    assert_eq!(subscriptions(&p).await, 4);
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let to = format!("https://{}/elsewhere", p.peer.authority());
    p.peer
        .set("/sub/a", Reply::new(307, "").header("location", &to));
    p.peer.set("/elsewhere", Reply::new(201, ""));
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
    assert_eq!(p.peer.hits("/elsewhere"), 0);
}

/// A name that resolves to an internal address passes the subscribe (names
/// are not resolved then) and is refused when connected to.
#[tokio::test]
async fn an_internal_address_is_never_connected_to() {
    let peer = RemotePeer::start().await;
    let client = peer.strict_client();
    let p = PushCast::through(peer, client, quick(), Limits::default()).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(p.peer.total_hits(), 0);
    assert!(browser.received(&p.peer).is_empty());
}

#[tokio::test]
async fn an_endless_answer_is_not_read() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let big = Reply::new(201, vec![b'x'; 8 << 20]).chunked();
    p.peer.set("/sub/a", big);
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
}

#[tokio::test]
async fn a_users_pushes_are_rate_limited() {
    let pace = Pace {
        per_user: (2, 1),
        ..quick()
    };
    let p = PushCast::with(pace, Limits::default()).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    for i in 0..4 {
        mention(&p, &format!("{i}")).await;
        p.flush().await;
    }
    assert_eq!(browser.received(&p.peer).len(), 2);
    // Every entry is in the feed all the same.
    let page = feed(&p.cast.env, &p.cast.bob, "").await;
    assert_eq!(entries(&page).len(), 4);
}

/// Push services that stall delay neither a create nor, once their user's
/// turn is the only thing they hold, anyone else's push.
#[tokio::test]
async fn a_stalling_service_delays_no_create_and_no_one_else() {
    let p = PushCast::new().await;
    p.browser(&p.cast.bob, "/sub/slow").await;
    let carols = p.browser(&p.cast.carol, "/sub/carol").await;
    let slow = Reply::new(201, "").delayed(Duration::from_secs(8));
    p.peer.set("/sub/slow", slow);
    let started = std::time::Instant::now();
    for i in 0..5 {
        mention(&p, &format!("{i}")).await;
    }
    let body = text("@carol@providera.com hi");
    post(&p.cast.env, &p.cast.alice, &p.cast.chan, body).await;
    until("carol's push", || !carols.received(&p.peer).is_empty()).await;
    assert!(started.elapsed() < Duration::from_secs(7));
    assert!(p.push().queue().unfinished() > 0, "bob's still stall");
    const { assert!(DRAINERS > 1) };
}

/// Nothing a push does fails a create: not a service that refuses
/// connections, and not a queue with no room.
#[tokio::test]
async fn creates_succeed_whatever_becomes_of_pushes() {
    let limits = Limits {
        per_user: 1,
        total: 1,
        ..Limits::default()
    };
    let p = PushCast::with(quick(), limits).await;
    let (env, bob): (_, &Party) = (&p.cast.env, &p.cast.bob);
    Browser::new(&p.peer.ip_authority().to_string(), "/gone")
        .subscribe(env, bob)
        .await;
    let hold = p.push().hold();
    for i in 0..3 {
        mention(&p, &format!("{i}")).await;
    }
    let body = text("@carol@providera.com hi");
    post(env, &p.cast.alice, &p.cast.chan, body).await;
    assert_eq!(p.push().queue().unfinished(), 1);
    assert_eq!(p.push().queue().dropped(), 3);
    drop(hold);
    p.flush().await;
    assert_eq!(entries(&feed(env, bob, "").await).len(), 3);
    assert_eq!(entries(&feed(env, &p.cast.carol, "").await).len(), 1);
}
