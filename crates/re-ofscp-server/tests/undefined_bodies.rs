//! A request that defines no body ignores any it carries, whatever it holds
//! (spec §2.5 *Undefined request bodies*, lost-conn/ofscp#54): every such
//! route answers, and does, what it would without one.

mod common;

use axum::http::StatusCode;
use common::contacts::{ask, blocks, list as contacts};
use common::follows::{follow, list as follows, remote_channel};
use common::groups::{Env, Party, create_group, env_with_remotes, group_body, id, join, local};
use common::invites::{create_invite, redeem, rows_of_group, token};
use common::members::{group_with_policy, join_http, roster};
use common::messages::{Chan, call, post, public_channel, raw, text};
use common::my_groups::{list as pointers, pointer_path, put, segment};
use common::notifications::{SETTINGS, prefs, set};
use serde_json::{Value, json};

/// Not JSON; JSON of no object; white space; an object of wrong types; a
/// body that would mean something elsewhere.
const UNDEFINED: [&str; 8] = [
    "not json",
    "{",
    "[]",
    "null",
    " ",
    "\r\n",
    r#"{"role":1}"#,
    "\u{feff}{}",
];

async fn sent(env: &Env, by: &Party, method: &str, path: &str, body: &str) -> (StatusCode, Value) {
    let (s, b) = raw(env, Some(by), method, path, body).await;
    let what = format!("{method} {path} with {body:?}: {s} {b}");
    assert_ne!(s, StatusCode::BAD_REQUEST, "{what}");
    (s, b)
}

/// A request that must answer `204`.
async fn done(env: &Env, by: &Party, method: &str, path: &str, body: &str) {
    let (s, b) = sent(env, by, method, path, body).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{method} {path} {body:?}: {b}");
}

async fn status(env: &Env, by: &Party, path: &str) -> StatusCode {
    call(env, Some(by), "GET", path, None).await.0
}

async fn message_and_reaction(env: &Env, by: &Party, chan: &Chan, body: &str) {
    let m = id(&post(env, by, chan, text("hi")).await);
    let unicode = Some(json!({"unicode": "+1"}));
    let reaction = chan.reaction(&m, "like");
    let (s, b) = call(env, Some(by), "PUT", &reaction, unicode).await;
    assert!(s.is_success(), "{b}");
    done(env, by, "DELETE", &reaction, body).await;
    let (_, page) = call(env, Some(by), "GET", &chan.reactions(&m), None).await;
    assert_eq!(page["items"], json!([]), "{body:?}");
    let path = chan.message(&m);
    done(env, by, "DELETE", &path, body).await;
    let (_, gone) = call(env, Some(by), "GET", &path, None).await;
    assert!(
        gone.get("deletedAt").is_some() || gone["errorCode"] == "not_found",
        "{gone}"
    );
}

#[tokio::test]
async fn deletes_ignore_an_undefined_body() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let remote = "https://b.example/api/groups/grp_9";
    for (i, body) in UNDEFINED.into_iter().enumerate() {
        let chan = public_channel(&env, &alice).await;
        let group = format!("/api/groups/{}", chan.g);
        message_and_reaction(&env, &alice, &chan, body).await;

        let (s, _) = follow(&env, &alice, &remote_channel(1)).await;
        assert!(s.is_success());
        let path = format!("/api/me/follows/{}", segment(&remote_channel(1)));
        done(&env, &alice, "DELETE", &path, body).await;
        assert_eq!(follows(&env, &alice).await, Vec::<Value>::new());

        let (s, _) = put(&env, &bob, remote, None).await;
        assert_eq!(s, StatusCode::OK);
        done(&env, &bob, "DELETE", &pointer_path(remote), body).await;
        assert_eq!(pointers(&env, &bob).await, Vec::<Value>::new());

        set(&env, &alice, "channel", &chan.c, "all").await;
        let path = format!("{SETTINGS}?scopeType=channel&scopeId={}", chan.c);
        let (s, b) = sent(&env, &alice, "DELETE", &path, body).await;
        assert_eq!((s, &b["cleared"]), (StatusCode::OK, &json!(true)), "{b}");
        assert_eq!(prefs(&env, &alice).await, Vec::<Value>::new());

        let inv = create_invite(&env, &alice, &chan.g, json!({})).await;
        let path = format!("{group}/invites/{}", id(&inv));
        done(&env, &alice, "DELETE", &path, body).await;
        assert_eq!(rows_of_group(&env, "GroupInvite", &chan.g).await, 0);

        join(&env, &chan.g, &bob, "member").await;
        let path = format!("{group}/members/bob@providera.com");
        done(&env, &alice, "DELETE", &path, body).await;
        assert_eq!(roster(&env, &alice, &chan.g).await.len(), 1);

        done(&env, &alice, "DELETE", &chan.channel(), body).await;
        let gone = status(&env, &alice, &chan.channel()).await;
        assert_eq!(gone, StatusCode::NOT_FOUND);
        done(&env, &alice, "DELETE", &group, body).await;
        assert_eq!(status(&env, &alice, &group).await, StatusCode::NOT_FOUND);

        // Last, the key that signs: revoked, it signs no more.
        let carol = local(&env, &format!("carol{i}")).await;
        let path = format!("/api/auth/device-keys/{}", carol.key_id);
        done(&env, &carol, "DELETE", &path, body).await;
        let after = status(&env, &carol, "/api/me").await;
        assert_eq!(after, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn posts_without_a_body_ignore_an_undefined_one() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    for body in UNDEFINED {
        let req = group_with_policy("group", "request", json!({}));
        let g = id(&create_group(&env, &alice, req).await);
        let group = format!("/api/groups/{g}");

        let (s, asked) = join_http(&env, &bob, &g, None).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{asked}");
        let path = format!("{group}/requests/{}/deny", id(&asked));
        let (s, b) = sent(&env, &alice, "POST", &path, body).await;
        assert!(s.is_success(), "{b}");
        assert_eq!(rows_of_group(&env, "JoinRequest", &g).await, 0);

        let (_, asked) = join_http(&env, &bob, &g, None).await;
        let path = format!("{group}/requests/{}/approve", id(&asked));
        let (s, b) = sent(&env, &alice, "POST", &path, body).await;
        assert!(s.is_success(), "{b}");
        assert_eq!(roster(&env, &alice, &g).await.len(), 2);

        let path = format!("{group}/leave");
        let (s, b) = sent(&env, &bob, "POST", &path, body).await;
        assert!(s.is_success(), "{b}");
        assert_eq!(roster(&env, &alice, &g).await.len(), 1);

        let t = token(&create_invite(&env, &alice, &g, json!({"maxUses": 1})).await);
        let path = format!("/api/invites/{t}/redeem");
        let (s, b) = sent(&env, &bob, "POST", &path, body).await;
        assert_eq!((s, &b["role"]), (StatusCode::OK, &json!("member")), "{b}");
        let (s, _) = redeem(&env, Some(&bob), &t).await;
        assert_eq!(s, StatusCode::CONFLICT, "its one use was spent");
        let path = format!("/api/invites/{t}/guest");
        let (s, b) = sent(&env, &bob, "POST", &path, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    }
}

/// Reads define no body either.
#[tokio::test]
async fn reads_ignore_an_undefined_body() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = id(&post(&env, &alice, &chan, text("hi")).await);
    let g = id(&create_group(&env, &alice, group_body("G", "public")).await);
    for body in UNDEFINED {
        for path in [
            "/api/me".to_owned(),
            "/api/me/groups".to_owned(),
            "/api/me/follows".to_owned(),
            "/api/me/notifications".to_owned(),
            "/api/me/privacy".to_owned(),
            "/api/me/read-markers".to_owned(),
            "/api/me/notification-settings".to_owned(),
            "/api/me/contacts".to_owned(),
            "/api/me/blocks".to_owned(),
            "/api/me/dm-settings".to_owned(),
            "/api/auth/device-keys".to_owned(),
            "/api/users/alice@providera.com/profile".to_owned(),
            "/api/push/public-key".to_owned(),
            format!("/api/groups/{g}"),
            format!("/api/groups/{g}/channels"),
            format!("/api/groups/{g}/members"),
            format!("/api/groups/{g}/requests"),
            format!("/api/groups/{g}/invites"),
            chan.channel(),
            chan.messages(),
            chan.message(&m),
            chan.replies(&m),
            chan.reactions(&m),
        ] {
            let bare = call(&env, Some(&alice), "GET", &path, None).await;
            assert_eq!(sent(&env, &alice, "GET", &path, body).await, bare, "{path}");
        }
    }
}

/// Accepting, removing, blocking and unblocking define no body.
#[tokio::test]
async fn contacts_and_blocks_ignore_an_undefined_body() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    for body in UNDEFINED {
        let (s, b) = ask(&env, &bob, "alice@providera.com").await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let (s, b) = sent(&env, &alice, "POST", "/api/me/contacts/bob/accept", body).await;
        assert_eq!(
            (s, &b["state"]),
            (StatusCode::OK, &json!("accepted")),
            "{b}"
        );
        done(&env, &alice, "DELETE", "/api/me/contacts/bob", body).await;
        assert_eq!(contacts(&env, &alice).await, Vec::<Value>::new());

        let (s, b) = sent(&env, &alice, "PUT", "/api/me/blocks/bob", body).await;
        assert_eq!(
            (s, &b["user"]),
            (StatusCode::CREATED, &json!("bob@providera.com"))
        );
        done(&env, &alice, "DELETE", "/api/me/blocks/bob", body).await;
        assert_eq!(blocks(&env, &alice).await, Vec::<String>::new());
    }
}
