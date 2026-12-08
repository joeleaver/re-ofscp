//! Web Push for direct messages (spec §10.3, §6.9; docs/decisions/0024,
//! 0036): a message delivered to a user with no live connection is
//! pushed as `dm`, but never a message request, nor to a user who has
//! declined or blocked its author.

mod common;

use common::dms::{block_of, consent, dm, sent};
use common::groups::{id, local};
use common::harness::SIGNED_AT;
use common::push::PushCast;
use common::ws::{Client, serve};
use re_ofscp_server::push::{DM_KIND, Job, Source};
use serde_json::json;

#[tokio::test]
async fn a_dm_to_someone_offline_is_pushed_as_the_spec_says() {
    let p = PushCast::new().await;
    let (env, alice, bob) = (&p.cast.env, &p.cast.alice, &p.cast.bob);
    let browser = p.browser(bob, "/sub/bob").await;
    let alices = p.browser(alice, "/sub/alice").await;
    let ab = dm(alice, bob);
    // Alice and bob share a group: bob's defaults accept her (§6.9).
    let m = sent(env, alice, bob, "p1", "lunch\nat noon?").await;
    p.flush().await;
    let want = json!({
        "title": "New direct message from alice",
        "body": "lunch at noon?",
        "tag": format!("dm:{ab}"),
        "data": {"type": "dm", "dmId": ab, "messageId": id(&m)},
    });
    assert_eq!(browser.payloads(&p.peer), [want]);
    let push = &browser.received(&p.peer)[0];
    assert_eq!(push.headers["urgency"], "high");
    // The author is never pushed their own message.
    assert!(alices.received(&p.peer).is_empty());
}

#[tokio::test]
async fn no_push_for_a_request_a_refusal_or_someone_connected() {
    let p = PushCast::new().await;
    let (env, alice, bob) = (&p.cast.env, &p.cast.alice, &p.cast.bob);
    let dave = local(env, "dave").await;
    let browser = p.browser(bob, "/sub/bob").await;
    let ab = dm(alice, bob);

    // A stranger's message is a request: never pushed.
    sent(env, &dave, bob, "q1", "hello?").await;
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());

    // Bob online: the message reaches his connection, not his browser.
    let addr = serve(env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.2").await;
    c.authenticate(
        &bob.actor,
        &bob.key_id,
        &bob.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    sent(env, alice, bob, "q2", "you there?").await;
    p.flush().await;
    assert!(browser.received(&p.peer).is_empty());
    drop(c);

    // Declined, then blocked: alice's messages are refused, and pushed
    // never.
    for refuse in ["decline", "block"] {
        if refuse == "decline" {
            assert!(consent(env, bob, &ab, "decline").await.0.is_success());
        } else {
            assert!(consent(env, bob, &ab, "accept").await.0.is_success());
            block_of(env, bob, alice).await;
        }
        let (s, _) = common::dms::send(env, alice, bob, &format!("r{refuse}"), "?").await;
        assert!(!s.is_success(), "{refuse}");
        p.flush().await;
        assert!(browser.received(&p.peer).is_empty(), "{refuse}");
    }
}

#[tokio::test]
async fn a_queued_push_is_checked_again_before_it_is_sent() {
    let p = PushCast::new().await;
    let (env, alice, bob) = (&p.cast.env, &p.cast.alice, &p.cast.bob);
    let ab = dm(alice, bob);
    let m = sent(env, alice, bob, "s1", "hi").await;
    p.flush().await;
    let job = || Job {
        owner: bob.id(),
        kind: DM_KIND,
        channel_id: ab.clone(),
        group_id: String::new(),
        message_id: id(&m),
    };
    let dms: &dyn Source = &*env.state.dms;
    assert!(dms.payload(&job()).await.is_some());
    // Bob declines, or blocks alice, after it was queued: not sent.
    assert!(consent(env, bob, &ab, "decline").await.0.is_success());
    assert!(dms.payload(&job()).await.is_none());
    assert!(consent(env, bob, &ab, "accept").await.0.is_success());
    assert!(dms.payload(&job()).await.is_some());
    block_of(env, bob, alice).await;
    assert!(dms.payload(&job()).await.is_none());
    // Never to its author.
    let alices = Job {
        owner: alice.id(),
        ..job()
    };
    assert!(dms.payload(&alices).await.is_none());
}
