//! Reaction keys that no request target can carry (spec §7.1 *Reactions*,
//! §4.4.2 *Targets*): an add whose `key` is exactly `.` or `..` is `400`
//! (`bad_request`) over REST and WebSocket alike, even when the actor
//! already holds that reaction, while one already stored is served
//! unchanged and can still be removed over WebSocket.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::assert_valid;
use common::groups::{Env, Party, env_with_remotes, join, local};
use common::harness::SIGNED_AT;
use common::messages::{
    Chan, assert_problem, call, post, public_channel, raw, reactions_page_schema, text,
};
use common::ws::{Client, serve};
use re_ofscp_server::db::Ql;
use serde_json::{Value, json};

const QUIET: Duration = Duration::from_millis(300);

/// `who`'s reaction `key` on message `m`, written straight to the store at
/// position `n` (the message's reactions so far plus one), as a provider
/// from before the rule could have stored it. The message's reaction
/// counter moves to `n`, as an add would have moved it.
async fn stored_reaction(env: &Env, chan: &Chan, m: &str, who: &Party, key: &str, n: i64) {
    let q = Ql::new("Reaction.create({ key: ")
        .str(&format!("{m} {} {key}", who.actor))
        .raw(", rpos: ")
        .str(&format!("{m}:{n}"))
        .raw(", reaction_id: ")
        .str(&format!("rct_stored{n}"))
        .raw(", message_id: ")
        .str(m)
        .raw(", channel_id: ")
        .str(&chan.c)
        .raw(", group_id: ")
        .str(&chan.g)
        .raw(", author: ")
        .str(&who.actor)
        .raw(", rkey: ")
        .str(key)
        .raw(", unicode: \"\", image: \"\", created_at: ")
        .unix_seconds(SIGNED_AT.unix_timestamp())
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
    let q = Ql::new("Message.filter(.message_id == ")
        .str(m)
        .raw(").update({ reaction_seq: ")
        .int(n)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

/// The keys of message `m`'s reactions, in listing order.
async fn keys(env: &Env, chan: &Chan, m: &str) -> Vec<Value> {
    let (s, page) = call(env, None, "GET", &chan.reactions(m), None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_valid(&reactions_page_schema(), &page);
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["key"].clone())
        .collect()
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

/// alice owns a public channel with one message by her; bob is a member
/// who already holds stored `.` and `..` reactions on it.
async fn setup() -> (Env, Chan, Party, Party, String) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    join(&env, &chan.g, &bob, "member").await;
    let m = common::groups::id(&post(&env, &alice, &chan, text("react to me")).await);
    stored_reaction(&env, &chan, &m, &bob, ".", 1).await;
    stored_reaction(&env, &chan, &m, &bob, "..", 2).await;
    (env, chan, alice, bob, m)
}

#[tokio::test]
async fn a_rest_add_of_a_dot_key_is_400_even_when_held_and_stored_ones_are_served() {
    let (env, chan, alice, bob, m) = setup().await;
    // Percent-encoded, as `%2e` (§4.4.2: "however spelled"), and as sent
    // literally; by alice, who holds none, and by bob, who holds both.
    for who in [&alice, &bob] {
        for key in ["%2E", "%2e", "%2E%2E", "%2e.", ".%2e"] {
            for body in ["", "{}", r#"{"unicode": "x"}"#] {
                let (s, p) = raw(&env, Some(who), "PUT", &chan.reaction(&m, key), body).await;
                assert_problem(s, StatusCode::BAD_REQUEST, &p);
                assert_eq!(p["errorCode"], "bad_request", "{key} {body}: {p}");
            }
        }
    }
    // A key that merely contains dots is an ordinary key.
    for key in ["...", ".a", "a.", "%2E%2E%2E%2E"] {
        let (s, r) = raw(&env, Some(&alice), "PUT", &chan.reaction(&m, key), "").await;
        assert_eq!(s, StatusCode::CREATED, "{key}: {r}");
    }
    // Unsigned, authentication answers first: 401. Signed, a dot-segment
    // key makes the target non-conforming (§4.4.2), and that `400` comes at
    // §4.5 step 2, before any of §7.1's checks: even a missing message is
    // not looked up (docs/decisions/0027).
    let (s, p) = raw(&env, None, "PUT", &chan.reaction(&m, "%2E"), "").await;
    assert_problem(s, StatusCode::UNAUTHORIZED, &p);
    let (s, p) = raw(
        &env,
        Some(&bob),
        "PUT",
        &chan.reaction("msg_nope", "%2E"),
        "",
    )
    .await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
    assert!(
        p["detail"].as_str().is_some_and(|d| d.contains("§4.4.2")),
        "{p}"
    );

    // The stored ones are served unchanged (the listing is newest first).
    assert_eq!(
        keys(&env, &chan, &m).await,
        ["....", "a.", ".a", "...", "..", "."].map(|k| json!(k))
    );
}

#[tokio::test]
async fn a_websocket_add_of_a_dot_key_is_bad_request_and_a_stored_one_is_removable() {
    let (env, chan, alice, bob, m) = setup().await;
    let mut b = connect(&env, &bob).await;
    let mut a = connect(&env, &alice).await;
    for c in [&mut a, &mut b] {
        let cmd = c.command("subscribe", json!({"channels": [chan.c]})).await;
        let ack = c.event().await;
        assert_eq!(
            (&ack["type"], &ack["correlationId"]),
            (&json!("subscribed"), &json!(cmd))
        );
    }
    let on =
        |key: &str| json!({"groupId": chan.g, "channelId": chan.c, "messageId": m, "key": key});

    // Refused for bob, who holds both, and for alice, who holds neither;
    // nothing is fanned out.
    for c in [&mut b, &mut a] {
        for key in [".", ".."] {
            let cmd = c.command("reaction.add", on(key)).await;
            let e = c.event().await;
            assert_eq!(e["type"], "error", "{key}: {e}");
            assert_eq!(e["data"]["code"], "bad_request", "{key}: {e}");
            assert_eq!(e["correlationId"], cmd);
        }
    }
    assert!(a.silent_for(QUIET).await);
    assert!(b.silent_for(QUIET).await);

    // Removing a stored one works and fans out.
    b.command("reaction.remove", on(".")).await;
    for c in [&mut b, &mut a] {
        let e = c.event().await;
        assert_eq!(e["type"], "reaction.removed", "{e}");
        assert_eq!(e["data"]["key"], ".");
        assert_eq!(e["data"]["author"], bob.actor);
    }
    assert_eq!(keys(&env, &chan, &m).await, [json!("..")]);
    // Once removed, it cannot be added again.
    let cmd = b.command("reaction.add", on(".")).await;
    let e = b.event().await;
    assert_eq!(
        (&e["data"]["code"], &e["correlationId"]),
        (&json!("bad_request"), &json!(cmd))
    );
    assert_eq!(keys(&env, &chan, &m).await, [json!("..")]);
}
