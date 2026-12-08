//! Blocks (§6.8) and DM settings (§6.9; docs/decisions/0030 *Blocking*,
//! *DM consent*; security requirement 9), on a real rhypedb-server: the
//! `/api/me/blocks` and `/api/me/dm-settings` endpoints, and what a block
//! does to contacts, privacy (§6.1) and notifications (§10.1).

mod common;

use axum::http::StatusCode;
use common::contacts::{
    accept, actor, ask, block, blocks, entry, event, list, presence, seed, seed_blocks, states,
    status_for, unblock,
};
use common::groups::{call, env_with_remotes, local, remote};
use common::harness::SIGNED_AT;
use common::messages::{post, reply, text};
use common::notifications::{Cast, all_entries, set};
use common::{assert_valid, schema};
use ofscp_core::wire::{SetDmAllow, SetDmOthers};
use re_ofscp_server::blocks::MAX_BLOCKS;
use re_ofscp_server::discovery::DM_CONSENT;
use re_ofscp_server::privacy::dm_prefs::DmPreferences;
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

    // Not oneself, in any form, and not a malformed reference.
    for me in ["alice", "alice@providera.com"] {
        let (s, b) = block(&env, &alice, me).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    let (s, b) = block(&env, &alice, "Bad Ref").await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    // A local reference names a user hosted here: an unknown or disabled
    // one is `404`, as on the profile routes (§6.8, §6.1 *Subject*).
    local(&env, "dora").await;
    let dora = env.state.accounts.store.find_user("dora").await.unwrap();
    let dora = dora.unwrap();
    env.state.accounts.disable_account(&dora, 0).await.unwrap();
    for gone in ["nobody", "dora@providera.com"] {
        let (s, b) = block(&env, &alice, gone).await;
        assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    }

    // Unblocking is never refused, for an unknown actor either.
    assert_eq!(unblock(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(unblock(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    assert_eq!(
        unblock(&env, &alice, "nobody").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(blocks(&env, &alice).await, ["zed@b.example"]);
}

/// §6.8: an existing block is `200` whatever the count, and a new one past
/// the limit `409`, after the `400` and `404` checks.
#[tokio::test]
async fn blocks_past_the_limit_are_refused() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let me = actor("alice@providera.com");
    seed_blocks(&env, &me, MAX_BLOCKS - 1, |i| {
        actor(&format!("user{i}@b.example"))
    })
    .await;
    // The last one allowed, then no more.
    let (s, b) = block(&env, &alice, "last@b.example").await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b) = block(&env, &alice, "over@b.example").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    // Existing blocks still answer `200`; the earlier checks still come
    // first.
    assert_eq!(
        block(&env, &alice, "user7@b.example").await.0,
        StatusCode::OK
    );
    let (s, b) = block(&env, &alice, "alice").await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    let (s, b) = block(&env, &alice, "nobody").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(blocks(&env, &alice).await.len(), MAX_BLOCKS);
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
    assert_eq!(s, StatusCode::CREATED);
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

/// Two users who block each other: a new request from either side is
/// `409` (the caller blocks the other, so must unblock first) before the
/// `403` `contact_refused` the other's block would give (§6.7 step 6),
/// and no row is made.
#[tokio::test]
async fn mutual_blocks_answer_the_callers_own_block_first() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    assert_eq!(block(&env, &alice, "bob").await.0, StatusCode::CREATED);
    assert_eq!(block(&env, &bob, "alice").await.0, StatusCode::CREATED);
    for (by, user) in [(&alice, "bob@providera.com"), (&bob, "alice@providera.com")] {
        let (s, b) = ask(&env, by, user).await;
        assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    }
    assert!(list(&env, &alice).await.is_empty());
    assert!(list(&env, &bob).await.is_empty());
    // With only the other's block left, it is the `403`.
    assert_eq!(unblock(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    let (s, b) = ask(&env, &alice, "bob@providera.com").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");
    let (s, b) = ask(&env, &bob, "alice@providera.com").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    assert!(list(&env, &alice).await.is_empty());
}

/// An accept skips the *Blocks* step (§6.7 step 6, §6.8 item 1): the block
/// deleted the pair's entries, so an accept from either side finds none
/// and is `404`, exactly as without a block.
#[tokio::test]
async fn an_accept_across_a_block_finds_nothing_to_accept() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let carol = local(&env, "carol").await;
    assert_eq!(
        ask(&env, &alice, "carol@providera.com").await.0,
        StatusCode::CREATED
    );
    // Carol's own request to bob, which his `accept` would answer.
    assert_eq!(
        ask(&env, &carol, "bob@b.example").await.0,
        StatusCode::CREATED
    );
    assert_eq!(block(&env, &carol, "alice").await.0, StatusCode::CREATED);
    assert_eq!(
        block(&env, &carol, "bob@b.example").await.0,
        StatusCode::CREATED
    );
    assert!(list(&env, &carol).await.is_empty());

    for (by, user) in [
        (&carol, "alice@providera.com"),
        (&alice, "carol@providera.com"),
    ] {
        let (s, b) = accept(&env, by, user).await;
        assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    }
    let (s, b) = event(&env, &bob, "accept", "bob@b.example", "carol@providera.com").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert!(list(&env, &alice).await.is_empty());
    assert!(list(&env, &carol).await.is_empty());
}

/// Only a new request meets the *Blocks* step. A row that raced the block
/// (seeded here as such a race could leave it) is crossed or repeated, so
/// it skips the step; the blocker's repeated `PUT` deletes it again
/// (§6.8 item 1).
#[tokio::test]
async fn crossed_and_repeated_requests_skip_the_blocks_step() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let carol = local(&env, "carol").await;
    let (a, c) = (actor("alice@providera.com"), actor("carol@providera.com"));
    assert_eq!(block(&env, &carol, "alice").await.0, StatusCode::CREATED);

    // Alice's racing request, repeated: `200` unchanged, not refused.
    seed(&env, 1, |_| (a.clone(), c.clone())).await;
    let (s, b) = ask(&env, &alice, "carol@providera.com").await;
    assert_eq!((s, b["state"].as_str()), (StatusCode::OK, Some("pending")));
    // Carol's crossing request: an acceptance, not `409`.
    let (s, b) = ask(&env, &carol, "alice@providera.com").await;
    assert_eq!((s, b["state"].as_str()), (StatusCode::OK, Some("accepted")));
    // The repeated block deletes the pair's row, accepted or not.
    assert_eq!(block(&env, &carol, "alice").await.0, StatusCode::OK);
    assert!(list(&env, &alice).await.is_empty());
    assert!(list(&env, &carol).await.is_empty());
    // New again, so refused again.
    let (s, b) = ask(&env, &carol, "alice@providera.com").await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    let (s, b) = ask(&env, &alice, "carol@providera.com").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "contact_refused");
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
async fn dm_settings_routes_follow_the_dm_consent_switch() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    if !DM_CONSENT {
        // §6.9: a provider that does not advertise `dmConsent` answers
        // these routes `404`, exactly as a route it does not have.
        let unknown = call(&env, Some(&alice), "GET", "/api/me/no-such-route", None).await;
        assert_eq!(unknown.0, StatusCode::NOT_FOUND, "{}", unknown.1);
        let body = json!({"allow": "nobody", "others": "refuse"});
        for (method, body) in [("GET", None), ("PUT", Some(body))] {
            for caller in [Some(&alice), Some(&carol), None] {
                let got = call(&env, caller, method, SETTINGS, body.clone()).await;
                assert_eq!(got, unknown, "{method}");
            }
        }
        return;
    }

    let settings = schema("dm-settings.json");
    let update = schema("dm-settings-update-request.json");
    let defaults = json!({"allow": "sharedGroups", "others": "requests", "metadata": []});
    let (s, b) = call(&env, Some(&alice), "GET", SETTINGS, None).await;
    assert_valid(&settings, &b);
    assert_eq!((s, b), (StatusCode::OK, defaults));

    for (allow, others) in [("contacts", "refuse"), ("nobody", "requests")] {
        // The request's own `metadata` is not kept.
        let meta = json!([{"schema": "https://x.example/s", "version": "1", "data": null}]);
        let body = json!({"allow": allow, "others": others, "metadata": meta});
        assert_valid(&update, &body);
        let want = json!({"allow": allow, "others": others, "metadata": []});
        let (s, b) = call(&env, Some(&alice), "PUT", SETTINGS, Some(body)).await;
        assert_valid(&settings, &b);
        assert_eq!((s, &b), (StatusCode::OK, &want));
        let (s, b) = call(&env, Some(&alice), "GET", SETTINGS, None).await;
        assert_eq!((s, b), (StatusCode::OK, want));
    }

    for bad in [
        json!({}),
        json!({"allow": "contacts"}),
        json!({"allow": "friends", "others": "refuse"}),
        json!({"allow": "contacts", "others": "maybe"}),
        json!({"allow": 1, "others": "refuse"}),
        json!({"allow": "contacts", "others": "refuse", "metadata": null}),
        json!({"allow": "contacts", "others": "refuse", "metadata": [{}]}),
        json!(["contacts"]),
        json!(["contacts", "refuse"]),
    ] {
        assert!(!update.is_valid(&bad), "{bad}");
        let (s, b) = call(&env, Some(&alice), "PUT", SETTINGS, Some(bad)).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    // Remote signers have no settings here.
    let (s, b) = call(&env, Some(&carol), "GET", SETTINGS, None).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "forbidden");
}

/// The DM settings store, which the routes serve once DM consent is on: the
/// defaults for a user who never set any, then what was put, per user.
#[tokio::test]
async fn dm_settings_store_keeps_each_users_preferences() {
    let env = env_with_remotes(&[]).await;
    let (alice, bob) = (actor("alice@providera.com"), actor("bob@providera.com"));
    let settings = &env.state.dm_settings;
    assert_eq!(
        settings.get(&alice).await.unwrap(),
        DmPreferences::default()
    );
    let now = SIGNED_AT.unix_timestamp();
    for (allow, others) in [
        (SetDmAllow::Contacts, SetDmOthers::Refuse),
        (SetDmAllow::Nobody, SetDmOthers::Requests),
    ] {
        let prefs = DmPreferences { allow, others };
        settings.put(&alice, prefs, now).await.unwrap();
        assert_eq!(settings.get(&alice).await.unwrap(), prefs);
    }
    assert_eq!(settings.get(&bob).await.unwrap(), DmPreferences::default());
}
