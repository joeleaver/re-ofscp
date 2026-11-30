//! Delivering pushes (spec §10.3; docs/decisions/0024), on a real
//! rhypedb-server and to a local https push service.

mod common;

use std::sync::{Arc, Weak};
use std::time::Duration;

use common::groups::{Party, id};
use common::harness::SIGNED_AT;
use common::messages::{call, post, text};
use common::notifications::{entries, feed, set};
use common::push::{Browser, PUBLIC_KEY, PushCast, advance, mention, quick, subscriptions, until};
use common::remote_peer::{RemotePeer, Reply};
use common::ws::{Client, serve};
use re_ofscp_server::push::queue::Limits;
use re_ofscp_server::push::{DRAINERS, Job, Pace, Parts, PayloadFuture, Push, Source};
use serde_json::json;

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

/// A push that held a drainer for long is followed by a rest, though its
/// service took it, and subscribing again does not end that.
#[tokio::test]
async fn a_slow_service_s_user_rests() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/slow").await;
    let slow = Reply::new(201, "").delayed(Duration::from_secs(3));
    p.peer.set("/sub/slow", slow);
    mention(&p, "one").await;
    p.flush().await;
    browser.subscribe(&p.cast.env, &p.cast.bob).await;
    mention(&p, "two").await;
    p.flush().await;
    assert_eq!(p.peer.hits("/sub/slow"), 1);
}

/// Whatever rest a `message` push is followed by, mentions are sent.
#[tokio::test]
async fn a_slow_message_push_rests_no_mention() {
    let p = PushCast::new().await;
    let (env, bob) = (&p.cast.env, &p.cast.bob);
    p.browser(bob, "/sub/slow").await;
    set(env, bob, "channel", &p.cast.chan.c, "all").await;
    let slow = Reply::new(201, "").delayed(Duration::from_secs(3));
    p.peer.set("/sub/slow", slow);
    for words in ["one", "two"] {
        post(env, &p.cast.alice, &p.cast.chan, text(words)).await;
        p.flush().await;
    }
    assert_eq!(p.peer.hits("/sub/slow"), 1, "message pushes rest");
    mention(&p, "three").await;
    p.flush().await;
    assert_eq!(p.peer.hits("/sub/slow"), 2);
}

/// Takes longer to say what a push says than a push may without a rest.
struct SlowSource;

impl Source for SlowSource {
    fn payload<'a>(&'a self, job: &'a Job) -> PayloadFuture<'a> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            serde_json::from_value(json!({
                "title": "New mention from alice",
                "body": "hi",
                "tag": "chan:grp_1",
                "data": {"type": "mention", "messageId": job.message_id},
            }))
            .ok()
        })
    }
}

/// Time of our own is not held against a user: a push whose checks were
/// slow is followed by no rest.
#[tokio::test]
async fn slow_checks_are_followed_by_no_rest() {
    let p = PushCast::new().await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let state = &p.cast.env.state;
    let push = Push::new(Parts {
        vapid: state.config.vapid.clone().unwrap(),
        contact: state.config.contact.clone(),
        home: state.config.domain.clone(),
        db: state.db.clone(),
        accounts: state.accounts.store.clone(),
        outbound: Arc::new(p.peer.allowed_client()),
        allow_hosts: p.peer.authorities(),
        clock: p.cast.env.clock.clone(),
        pace: quick(),
        limits: Limits::default(),
    });
    let source: Arc<dyn Source> = Arc::new(SlowSource);
    let weak: Weak<dyn Source> = Arc::downgrade(&source);
    push.attach(weak);
    for message in ["msg_1", "msg_2"] {
        push.offer(Job {
            owner: p.cast.bob.id(),
            kind: "mention",
            channel_id: p.cast.chan.c.clone(),
            group_id: p.cast.chan.g.clone(),
            message_id: message.to_owned(),
        });
        push.flush().await;
    }
    assert_eq!(browser.payloads(&p.peer).len(), 2);
}

/// Someone without subscriptions takes no place in the queue, until they
/// subscribe.
#[tokio::test]
async fn a_user_known_to_have_none_is_not_queued() {
    let p = PushCast::new().await;
    mention(&p, "one").await;
    p.flush().await;
    let hold = p.push().hold();
    mention(&p, "two").await;
    p.cast.env.state.notifications.flush().await;
    assert_eq!(p.push().unfinished(), 0);
    drop(hold);
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    mention(&p, "three").await;
    p.flush().await;
    assert_eq!(browser.payloads(&p.peer).len(), 1);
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
/// Not even one the operator lets the provider's own requests reach
/// (`OUTBOUND_ALLOW_HOSTS`, as here): users choose push endpoints.
#[tokio::test]
async fn an_internal_address_is_never_connected_to() {
    let peer = RemotePeer::start().await;
    let p = PushCast::through(peer, Vec::new(), quick(), Limits::default()).await;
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

#[tokio::test]
async fn a_push_not_sent_costs_nothing_of_the_rate() {
    let pace = Pace {
        per_user: (1, 1),
        ..quick()
    };
    let p = PushCast::with(pace, Limits::default()).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let hold = p.push().hold();
    let m = mention(&p, "oops").await;
    let path = p.cast.chan.message(&m);
    let (s, b) = call(&p.cast.env, Some(&p.cast.alice), "DELETE", &path, None).await;
    assert!(s.is_success(), "{s} {b}");
    drop(hold);
    p.flush().await;
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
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
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(p.push().unfinished() > 0, "bob's still stall");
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
    assert_eq!(p.push().unfinished(), 1);
    drop(hold);
    p.flush().await;
    assert_eq!(entries(&feed(env, bob, "").await).len(), 3);
    assert_eq!(entries(&feed(env, &p.cast.carol, "").await).len(), 1);
}
