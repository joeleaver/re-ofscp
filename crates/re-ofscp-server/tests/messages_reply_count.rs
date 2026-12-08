//! `replyCount` (spec §7.2 MAY, docs/decisions/0017): every message served
//! carries the number of its replies that were written, tombstones
//! included, on REST and over the WebSocket; a reply position taken by a
//! create that never wrote its reply is given back.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, env_with_remotes, id, local};
use common::harness::SIGNED_AT;
use common::messages::{Chan, call, message_schema, post, public_channel, reply, text};
use common::ws::{Client, serve};
use common::{assert_valid, schema};
use re_ofscp_server::db::Ql;
use serde_json::{Value, json};

async fn setup() -> (Env, Party, Chan) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    (env, alice, chan)
}

/// The message `m` as `GET` serves it, checked against `message.json`.
async fn get(env: &Env, by: &Party, chan: &Chan, m: &str) -> Value {
    let (s, got) = call(env, Some(by), "GET", &chan.message(m), None).await;
    assert_eq!(s, StatusCode::OK, "{got}");
    assert_valid(&message_schema(), &got);
    got
}

/// The items of a page at `path`, each checked against `message.json`.
async fn items(env: &Env, by: &Party, path: &str) -> Vec<Value> {
    let (s, page) = call(env, Some(by), "GET", path, None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let items = page["items"].as_array().unwrap().clone();
    for m in &items {
        assert_valid(&message_schema(), m);
    }
    items
}

#[tokio::test]
async fn reply_count_counts_written_replies_tombstones_included() {
    let (env, alice, chan) = setup().await;
    let parent = id(&post(&env, &alice, &chan, text("parent")).await);
    assert_eq!(get(&env, &alice, &chan, &parent).await["replyCount"], 0);

    let first = id(&post(&env, &alice, &chan, reply("one", &parent)).await);
    post(&env, &alice, &chan, reply("two", &parent)).await;
    let (s, body) = call(&env, Some(&alice), "DELETE", &chan.message(&first), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");

    // The single GET, history and the replies list agree.
    assert_eq!(get(&env, &alice, &chan, &parent).await["replyCount"], 2);
    let history = items(&env, &alice, &chan.messages()).await;
    let listed = history.iter().find(|m| m["id"] == parent.as_str()).unwrap();
    assert_eq!(listed["replyCount"], 2, "{listed}");
    let replies = items(&env, &alice, &chan.replies(&parent)).await;
    assert_eq!(replies.len(), 2, "the tombstone stays listed");
    for r in &replies {
        assert_eq!(r["replyCount"], 0, "{r}");
    }
    // A non-member reading the public channel sees the same count.
    let otto = local(&env, "otto").await;
    assert_eq!(get(&env, &otto, &chan, &parent).await["replyCount"], 2);
}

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

#[tokio::test]
async fn live_events_carry_the_reply_count_and_a_reply_sends_none_for_its_parent() {
    let (env, alice, chan) = setup().await;
    let mut c = connect(&env, &alice).await;
    let cmd = c.command("subscribe", json!({"channels": [chan.c]})).await;
    let ack = c.event().await;
    assert_eq!(ack["type"], "subscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);

    let parent = id(&post(&env, &alice, &chan, text("parent")).await);
    let e = c.event().await;
    assert_valid(&schema("ws/message-created.json"), &e);
    assert_eq!(e["data"]["message"]["replyCount"], 0, "{e}");

    post(&env, &alice, &chan, reply("one", &parent)).await;
    // The reply's own event, and nothing for the parent (advisory count).
    let e = c.event().await;
    assert_eq!(e["type"], "message.created", "{e}");
    assert_eq!(e["data"]["message"]["reference"]["id"], parent.as_str());

    let path = chan.message(&parent);
    let (s, edited) = call(&env, Some(&alice), "PATCH", &path, Some(text("edited"))).await;
    assert_eq!(s, StatusCode::OK, "{edited}");
    assert_eq!(edited["replyCount"], 1, "{edited}");
    let e = c.event().await;
    assert_valid(&schema("ws/message-updated.json"), &e);
    assert_eq!(e["data"]["message"]["id"], parent.as_str(), "{e}");
    assert_eq!(e["data"]["message"]["replyCount"], 1, "{e}");
}

/// The parent's reply counter, as stored.
async fn reply_seq(env: &Env, parent: &str) -> i64 {
    #[derive(serde::Deserialize)]
    struct Row {
        reply_seq: i64,
    }
    let q = Ql::new("Message.filter(.message_id == ")
        .str(parent)
        .raw(")");
    env.state.db.one::<Row>(&q).await.unwrap().data.reply_seq
}

/// Leave a reply to `parent` by `author` pending on `chan`'s log as a
/// process that stopped part-way would: its log position and its reply
/// position taken, but no message written.
async fn stalled_reply(env: &Env, chan: &Chan, author: &Party, parent: &str) {
    #[derive(serde::Deserialize)]
    struct Log {
        last_seq: i64,
        message_count: i64,
    }
    let db = &env.state.db;
    let q = Ql::new("ChannelLog.filter(.channel_id == ")
        .str(&chan.c)
        .raw(")");
    let log = db.one::<Log>(&q).await.unwrap().data;
    let q = Ql::new("ChannelLog.filter(.channel_id == ")
        .str(&chan.c)
        .raw(").update({ last_seq: ")
        .int(log.last_seq + 1)
        .raw(", message_count: ")
        .int(log.message_count + 1)
        .raw(", pending_id: \"msg_stalled\", pending_author: ")
        .str(&author.actor)
        .raw(", pending_parent: ")
        .str(parent)
        .raw(" })");
    db.execute(&q).await.unwrap();
    let seq = reply_seq(env, parent).await;
    let q = Ql::new("Message.filter(.message_id == ")
        .str(parent)
        .raw(").update({ reply_seq: ")
        .int(seq + 1)
        .raw(" })");
    db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn a_reply_left_part_way_gives_its_position_back() {
    let (env, alice, chan) = setup().await;
    let parent = id(&post(&env, &alice, &chan, text("parent")).await);
    post(&env, &alice, &chan, reply("one", &parent)).await;
    stalled_reply(&env, &chan, &alice, &parent).await;
    assert_eq!(reply_seq(&env, &parent).await, 2, "taken, not written");

    // The next create settles the stalled one, so the count is exact.
    post(&env, &alice, &chan, reply("two", &parent)).await;
    assert_eq!(get(&env, &alice, &chan, &parent).await["replyCount"], 2);
    let replies = items(&env, &alice, &chan.replies(&parent)).await;
    assert_eq!(replies.len(), 2);
    assert_eq!(reply_seq(&env, &parent).await, 2);
}
