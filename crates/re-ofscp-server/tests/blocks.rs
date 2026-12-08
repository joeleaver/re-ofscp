//! Blocks and DM preferences (docs/decisions/0030 *Blocking*, *DM
//! consent*; security requirement 9), on a real rhypedb-server: the
//! `/api/me/blocks` and `/api/me/dm-settings` endpoints, and what a block
//! does to contacts, privacy (§6.1) and notifications (§10.1).

mod common;

use axum::http::StatusCode;
use common::contacts::{
    accept, actor, ask, block, blocks, entry, event, list, presence, remove, seed, states,
    status_for, unblock,
};
use common::groups::{call, env_with_remotes, local, remote};
use common::harness::SIGNED_AT;
use common::messages::{post, reply, text};
use common::notifications::{Cast, all_entries, set};
use serde_json::{Value, json};

const SETTINGS: &str = "/api/me/dm-settings";

fn assert_problem(status: StatusCode, body: &Value, want: StatusCode, code: &str) {
    assert_eq!(status, want, "{body}");
    assert_eq!(body["errorCode"], code, "{body}");
}

#[tokio::test]
async fn block_list_and_unblock() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    local(&env, "bob").await;

    let (s, b) = block(&env, &alice, "bob").await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["user"], "bob@providera.com");
    assert!(b["createdAt"].is_string(), "{b}");
    // Again: 200, the same block. Remote users can be blocked too.
    let (s, again) = block(&env, &alice, "bob@providera.com").await;
    assert_eq!((s, &again), (StatusCode::OK, &b));
    // A minute later, so the list's newest-first order shows.
    env.clock.set(SIGNED_AT + time::Duration::seconds(60));
    assert_eq!(
        block(&env, &alice, "zed@b.example").await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        blocks(&env, &alice).await,
        ["zed@b.example", "bob@providera.com"]
    );

    // Not oneself, and not a malformed reference.
    let (s, b) = block(&env, &alice, "alice").await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    let (s, b) = block(&env, &alice, "Bad Ref").await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");

    assert_eq!(unblock(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(unblock(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(blocks(&env, &alice).await, ["zed@b.example"]);
}

#[tokio::test]
async fn a_block_ends_the_contact_and_refuses_new_requests() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let carol = local(&env, "carol").await;

    // An accepted contact goes when either side blocks.
    ask(&env, &carol, "alice@providera.com").await;
    accept(&env, &alice, "carol").await;
    assert_eq!(block(&env, &carol, "alice").await.0, StatusCode::CREATED);
    assert!(list(&env, &alice).await.is_empty());
    assert!(list(&env, &carol).await.is_empty());

    // The blocked party's request is refused...
    let (s, b) = ask(&env, &alice, "carol@providera.com").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");
    // ...and the blocker must unblock before asking.
    let (s, b) = ask(&env, &carol, "alice@providera.com").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    assert!(list(&env, &carol).await.is_empty());

    // Over federation too, and a pending request goes with the block.
    let (s, _) = event(
        &env,
        &bob,
        "request",
        "bob@b.example",
        "alice@providera.com",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        block(&env, &alice, "bob@b.example").await.0,
        StatusCode::CREATED
    );
    assert!(list(&env, &alice).await.is_empty());
    let (s, b) = event(
        &env,
        &bob,
        "request",
        "bob@b.example",
        "alice@providera.com",
    )
    .await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");

    // Unblocking restores nothing, but asking works again.
    assert_eq!(unblock(&env, &carol, "alice").await, StatusCode::NO_CONTENT);
    assert!(list(&env, &carol).await.is_empty());
    assert_eq!(
        ask(&env, &carol, "alice@providera.com").await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        states(&env, &alice).await,
        [entry("carol@providera.com", "pending", "incoming")]
    );
}

/// An accept is refused across a block as a request is. A block deletes
/// the pair's row, so the rows here are seeded as a request racing the
/// block could leave them.
#[tokio::test]
async fn an_accept_across_a_block_is_refused() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let carol = local(&env, "carol").await;
    let (a, c) = (actor("alice@providera.com"), actor("carol@providera.com"));
    assert_eq!(block(&env, &carol, "alice").await.0, StatusCode::CREATED);

    // The blocker accepting: `409`, as asking would be.
    seed(&env, 1, |_| (a.clone(), c.clone())).await;
    let (s, b) = accept(&env, &carol, "alice@providera.com").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    // The blocked party accepting: `contact_refused`.
    assert_eq!(remove(&env, &carol, "alice").await, StatusCode::NO_CONTENT);
    seed(&env, 1, |_| (c.clone(), a.clone())).await;
    let (s, b) = accept(&env, &alice, "carol@providera.com").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");
    assert_eq!(
        states(&env, &alice).await,
        [entry("carol@providera.com", "pending", "incoming")]
    );
}

#[tokio::test]
async fn a_blocked_viewer_sees_what_a_denied_one_does() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    status_for(&env, &alice, "authenticated").await;
    assert_eq!(presence(&env, &bob, "alice").await["status"], "here");

    block(&env, &alice, "bob").await;
    let hidden = json!({"availability": "offline", "metadata": []});
    assert_eq!(presence(&env, &bob, "alice").await, hidden);
    assert_eq!(presence(&env, &carol, "alice").await["status"], "here");
    // Only the blocker's own settings narrow: alice still sees bob's.
    status_for(&env, &bob, "authenticated").await;
    assert_eq!(presence(&env, &alice, "bob").await["status"], "here");

    unblock(&env, &alice, "bob").await;
    assert_eq!(presence(&env, &bob, "alice").await["status"], "here");
}

#[tokio::test]
async fn nothing_a_blocked_author_writes_notifies_the_blocker() {
    let cast = Cast::new().await;
    let env = &cast.env;
    let parent = id_of(post(env, &cast.bob, &cast.chan, text("a question")).await);
    let other = id_of(post(env, &cast.carol, &cast.chan, text("hi")).await);
    block(env, &cast.bob, "alice").await;
    set(env, &cast.bob, "channel", &cast.chan.c, "all").await;
    set(env, &cast.carol, "channel", &cast.chan.c, "all").await;

    // A mention, a reply and a plain message (an all-mode entry).
    for body in [
        text("@bob @carol hello"),
        reply("an answer", &parent),
        text("news"),
    ] {
        post(env, &cast.alice, &cast.chan, body).await;
    }
    // The all-mode entries are made by the background queue: wait until
    // it has handled every post (the feed reads wait too, but this keeps
    // the bob check from depending on it). Carol, who blocked no one, gets
    // every entry, which shows the queue ran.
    env.state.notifications.flush().await;
    assert_eq!(all_entries(env, &cast.carol).await.len(), 3);
    assert!(all_entries(env, &cast.bob).await.is_empty());
    // Others' messages still reach bob, and alice still sees his.
    let mention = id_of(post(env, &cast.carol, &cast.chan, reply("@bob", &other)).await);
    assert_eq!(
        all_entries(env, &cast.bob).await,
        [("mention".to_owned(), mention)]
    );
    let to_alice = id_of(post(env, &cast.bob, &cast.chan, text("@alice hi")).await);
    assert_eq!(
        all_entries(env, &cast.alice).await,
        [("mention".to_owned(), to_alice)]
    );
}

fn id_of(message: Value) -> String {
    message["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn dm_settings_default_and_change() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;

    let defaults = json!({"allow": "sharedGroups", "others": "requests"});
    let (s, b) = call(&env, Some(&alice), "GET", SETTINGS, None).await;
    assert_eq!((s, b), (StatusCode::OK, defaults));

    for (allow, others) in [("contacts", "refuse"), ("nobody", "requests")] {
        let body = json!({"allow": allow, "others": others});
        let (s, b) = call(&env, Some(&alice), "PUT", SETTINGS, Some(body.clone())).await;
        assert_eq!((s, &b), (StatusCode::OK, &body));
        let (s, b) = call(&env, Some(&alice), "GET", SETTINGS, None).await;
        assert_eq!((s, b), (StatusCode::OK, body));
    }

    for bad in [
        json!({}),
        json!({"allow": "contacts"}),
        json!({"allow": "friends", "others": "refuse"}),
        json!({"allow": "contacts", "others": "maybe"}),
        json!({"allow": 1, "others": "refuse"}),
        json!(["contacts"]),
    ] {
        let (s, b) = call(&env, Some(&alice), "PUT", SETTINGS, Some(bad)).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    // Remote signers have no settings here.
    let (s, b) = call(&env, Some(&carol), "GET", SETTINGS, None).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "forbidden");
}
