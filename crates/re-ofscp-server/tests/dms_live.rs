//! Implicit DM delivery (spec §7.4 *Real-time*, §6.9): `dm.message`
//! reaches the recipient's connections without a subscription, and
//! `dm.conversation` comes first when a delivery creates the recipient's
//! entry or changes its consent; a local author hears of their own
//! conversation too.

mod common;

use std::time::Duration;

use common::dms::{consent, dm, pointer, sent};
use common::groups::{Env, Party, env_with_remotes, local, remote};
use common::harness::SIGNED_AT;
use common::schema;
use common::ws::{Client, serve};
use serde_json::json;

async fn connect(env: &Env, who: &Party) -> Client {
    let addr = serve(env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.2").await;
    c.authenticate(
        &who.actor,
        &who.key_id,
        &who.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    c
}

/// The DM events among the next ones, until quiet.
async fn dm_events(c: &mut Client) -> Vec<serde_json::Value> {
    c.events_for(Duration::from_millis(300))
        .await
        .into_iter()
        .filter(|e| e["type"].as_str().is_some_and(|t| t.starts_with("dm.")))
        .collect()
}

#[tokio::test]
async fn the_recipient_hears_of_a_new_conversation_before_its_message() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    let mut one = connect(&env, &alice).await;
    let mut two = connect(&env, &alice).await;

    let m = sent(&env, &carol, &alice, "v1", "hello").await;
    for c in [&mut one, &mut two] {
        let events = dm_events(c).await;
        let kinds: Vec<_> = events.iter().map(|e| e["type"].clone()).collect();
        assert_eq!(kinds, [json!("dm.conversation"), json!("dm.message")]);
        common::assert_valid(&schema("ws/dm-conversation.json"), &events[0]);
        common::assert_valid(&schema("ws/dm-message.json"), &events[1]);
        assert_eq!(events[0]["data"]["conversation"]["id"], ca);
        assert_eq!(events[0]["data"]["conversation"]["consent"], "request");
        assert_eq!(events[1]["data"]["message"]["id"], m["id"]);
    }

    // The next request changes nothing listed: only its message.
    sent(&env, &carol, &alice, "v2", "hello?").await;
    let kinds: Vec<_> = dm_events(&mut one)
        .await
        .iter()
        .map(|e| e["type"].clone())
        .collect();
    assert_eq!(kinds, [json!("dm.message")]);
    let kinds: Vec<_> = dm_events(&mut two)
        .await
        .iter()
        .map(|e| e["type"].clone())
        .collect();
    assert_eq!(kinds, [json!("dm.message")]);

    // Accepting is announced to the caller's connections; the next
    // message then comes alone.
    consent(&env, &alice, &ca, "accept").await;
    let events = dm_events(&mut two).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["data"]["conversation"]["consent"], "accepted");
    dm_events(&mut one).await;
    sent(&env, &carol, &alice, "v3", "yay").await;
    let kinds: Vec<_> = dm_events(&mut one)
        .await
        .iter()
        .map(|e| e["type"].clone())
        .collect();
    assert_eq!(kinds, [json!("dm.message")]);
}

#[tokio::test]
async fn a_local_author_and_a_pointer_reach_the_authors_connections() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let mut bobs = connect(&env, &bob).await;
    let mut alices = connect(&env, &alice).await;

    // Bob writes: his own conversation is announced to him, and the
    // message itself only to alice, whose inbox holds it.
    let m = sent(&env, &bob, &alice, "a1", "hi").await;
    let events = dm_events(&mut bobs).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["type"], "dm.conversation");
    let c = &events[0]["data"]["conversation"];
    assert_eq!(
        (&c["consent"], &c["lastMessage"]["id"]),
        (&json!("accepted"), &m["id"])
    );
    let kinds: Vec<_> = dm_events(&mut alices)
        .await
        .iter()
        .map(|e| e["type"].clone())
        .collect();
    assert_eq!(kinds, [json!("dm.conversation"), json!("dm.message")]);

    // A pointer is announced to all the caller's connections.
    let carol = "carol@b.example";
    let ac = common::dms::dm_of(&alice.actor, carol);
    pointer(&env, &alice, &ac, json!({"with": carol})).await;
    let events = dm_events(&mut alices).await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["data"]["conversation"]["id"], ac);
}
