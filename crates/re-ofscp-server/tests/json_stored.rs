//! Rows whose stored JSON cannot be read (docs/decisions/0025): one fails no
//! listing, shows nobody what they could not read, and is not overwritten by
//! a change to something else.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, env_with_remotes, join, local};
use common::harness::SIGNED_AT;
use common::json_text::{RESERVED, nested};
use common::messages::{
    Chan, assert_problem, call, group_and_channel, ids, message_schema, next_cursor, post,
    public_channel, reply, text,
};
use common::ws::{Client, serve};
use re_ofscp_server::db::Ql;
use serde::Deserialize;
use serde_json::{Value, json};

const OK: StatusCode = StatusCode::OK;

/// Texts of a metadata list no client could be given.
fn bad_lists() -> [String; 2] {
    [
        nested(130),
        format!(
            r#"[{{"schema":"https://e.example/s","version":"1","data":{{"{}":"1"}}}}]"#,
            RESERVED[0]
        ),
    ]
}

async fn set(env: &Env, what: Ql, field: &'static str, value: &str) {
    let q = what
        .raw(").update({ ")
        .raw(field)
        .raw(": ")
        .str(value)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

async fn set_doc(env: &Env, kind: &'static str, id: &str, value: &str) {
    set(env, Ql::new(kind).str(id), "doc", value).await;
}

#[derive(Deserialize)]
struct Doc {
    doc: String,
}

async fn doc(env: &Env, kind: &'static str, id: &str) -> String {
    let q = Ql::new(kind).str(id).raw(")");
    env.state.db.one::<Doc>(&q).await.unwrap().data.doc
}

const MESSAGE: &str = "Message.filter(.message_id == ";
const GROUP: &str = "Group.filter(.group_id == ";
const CHANNEL: &str = "Channel.filter(.channel_id == ";

async fn get(env: &Env, by: &Party, path: &str) -> Value {
    let (s, j) = call(env, Some(by), "GET", path, None).await;
    assert_eq!(s, OK, "{path}: {j}");
    j
}

/// Every message of the listing at `path`, two to a page.
async fn pages(env: &Env, by: &Party, path: &str) -> Vec<Value> {
    let mut all = Vec::new();
    let mut at = format!("{path}?limit=2");
    loop {
        let page = get(env, by, &at).await;
        all.extend(page["items"].as_array().unwrap().clone());
        match next_cursor(&page) {
            Some(c) => at = format!("{path}?limit=2&cursor={c}"),
            None => return all,
        }
        assert!(all.len() < 50, "the listing does not advance");
    }
}

fn message_doc(list: &str) -> String {
    format!(r#"{{"content":{{"text":"kept","mime":"text/plain"}},"metadata":{list}}}"#)
}

struct Thread {
    env: Env,
    alice: Party,
    chan: Chan,
    parent: String,
    replies: Vec<String>,
}

async fn thread() -> Thread {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let id = |m: Value| m["id"].as_str().unwrap().to_owned();
    let parent = id(post(&env, &alice, &chan, text("parent")).await);
    let mut replies = Vec::new();
    for n in 0..5 {
        let m = reply(&format!("reply {n}"), &parent);
        replies.push(id(post(&env, &alice, &chan, m).await));
    }
    Thread {
        env,
        alice,
        chan,
        parent,
        replies,
    }
}

#[tokio::test]
async fn a_message_with_unreadable_metadata_is_served_without_it() {
    let t = thread().await;
    let bad = t.replies[2].as_str();
    for list in bad_lists() {
        set_doc(&t.env, MESSAGE, bad, &message_doc(&list)).await;
        for path in [t.chan.messages(), t.chan.replies(&t.parent)] {
            let all = pages(&t.env, &t.alice, &path).await;
            let got: Vec<&str> = all.iter().map(|m| m["id"].as_str().unwrap()).collect();
            for id in &t.replies {
                assert_eq!(got.iter().filter(|g| *g == id).count(), 1, "{path}");
            }
        }
        let m = get(&t.env, &t.alice, &t.chan.message(bad)).await;
        assert_eq!(m["content"]["text"], "kept");
        assert_eq!(m.get("metadata").cloned().unwrap_or(json!([])), json!([]));
        assert!(message_schema().is_valid(&m), "{m}");
        // An edit of something else keeps it.
        let edit = Some(json!({"tags": ["a"]}));
        let path = t.chan.message(bad);
        let (s, j) = call(&t.env, Some(&t.alice), "PATCH", &path, edit).await;
        assert_eq!(s, OK, "{j}");
        assert_eq!(j["tags"], json!(["a"]));
        let stored = doc(&t.env, MESSAGE, bad).await;
        assert!(stored.contains(&list), "{stored}");
    }
}

#[tokio::test]
async fn a_message_that_cannot_be_read_keeps_its_place() {
    let t = thread().await;
    let bad = t.replies[2].as_str();
    let text = r#"{"content":5,"secret":"unread"}"#;
    set_doc(&t.env, MESSAGE, bad, text).await;
    for path in [t.chan.messages(), t.chan.replies(&t.parent)] {
        let all = pages(&t.env, &t.alice, &path).await;
        for id in &t.replies {
            assert_eq!(all.iter().filter(|m| m["id"] == **id).count(), 1, "{path}");
        }
        let m = all.iter().find(|m| m["id"] == bad).unwrap();
        assert_eq!(m["content"], json!({"text": "", "mime": "text/plain"}));
        assert_eq!(m["author"], t.alice.actor);
        assert!(message_schema().is_valid(m), "{m}");
        assert!(!m.to_string().contains("unread"));
    }

    // It is replayed too, and what follows it.
    let addr = serve(t.env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.4").await;
    let now = SIGNED_AT.unix_timestamp();
    let a = &t.alice;
    c.authenticate(&a.actor, &a.key_id, &a.key, now).await;
    let since = json!({"channels": [t.chan.c], "since": {(t.chan.c.clone()): "t1"}});
    c.command("subscribe", since).await;
    let mut replayed = Vec::new();
    while replayed.len() < t.replies.len() {
        let e = c.event().await;
        if e["type"] == "message.created" {
            replayed.push(e["data"]["message"]["id"].as_str().unwrap().to_owned());
        }
    }
    assert_eq!(replayed, t.replies);

    // Only its author learns that it cannot be edited, and nothing changes.
    let path = t.chan.message(bad);
    let bob = local(&t.env, "bob").await;
    join(&t.env, &t.chan.g, &bob, "member").await;
    let edit = || Some(json!({"tags": ["a"]}));
    let (s, p) = call(&t.env, Some(&bob), "PATCH", &path, edit()).await;
    assert_problem(s, StatusCode::FORBIDDEN, &p);
    let (s, p) = call(&t.env, Some(&t.alice), "PATCH", &path, edit()).await;
    assert_problem(s, StatusCode::CONFLICT, &p);
    assert_eq!(doc(&t.env, MESSAGE, bad).await, text);
    // It can be deleted.
    let (s, _) = call(&t.env, Some(&t.alice), "DELETE", &path, None).await;
    assert!(s.is_success(), "{s}");
    let m = get(&t.env, &t.alice, &path).await;
    assert!(m["deletedAt"].is_string(), "{m}");
}

#[tokio::test]
async fn a_message_that_cannot_be_read_is_hidden_as_any_other() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let eve = local(&env, "eve").await;
    let chan = group_and_channel(
        &env,
        &alice,
        "private",
        json!({}),
        json!({"type": "text", "tier": "private"}),
    )
    .await;
    let m = post(&env, &alice, &chan, text("hi")).await;
    let m = m["id"].as_str().unwrap();
    for path in [chan.messages(), chan.message(m)] {
        let before = call(&env, Some(&eve), "GET", &path, None).await.0;
        assert!(before.is_client_error());
        set_doc(&env, MESSAGE, m, "{").await;
        for by in [Some(&eve), None] {
            let (s, _) = call(&env, by, "GET", &path, None).await;
            assert!(s.is_client_error(), "{path}: {s}");
        }
        get(&env, &alice, &path).await;
    }
}

#[tokio::test]
async fn unreadable_group_and_channel_metadata_is_kept() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let group = format!("/api/groups/{}", chan.g);
    for list in bad_lists() {
        let g = format!(r#"{{"description":"d","permissions":{{"post":[]}},"metadata":{list}}}"#);
        set_doc(&env, GROUP, &chan.g, &g).await;
        let c = format!(r#"{{"name":"n","metadata":{list}}}"#);
        set_doc(&env, CHANNEL, &chan.c, &c).await;
        for (path, kind, id) in [
            (group.clone(), GROUP, &chan.g),
            (chan.channel(), CHANNEL, &chan.c),
        ] {
            let read = get(&env, &alice, &path).await;
            assert_eq!(
                read.get("metadata").cloned().unwrap_or(json!([])),
                json!([])
            );
            let name = json!({"name": format!("renamed {}", list.len())});
            let (s, j) = call(&env, Some(&alice), "PATCH", &path, Some(name)).await;
            assert_eq!(s, OK, "{j}");
            let stored = doc(&env, kind, id).await;
            assert!(stored.contains(&list), "{stored}");
            // A client may replace it.
            let next = json!([{"schema": "https://e.example/s", "version": "1", "data": 1}]);
            let body = Some(json!({"metadata": next}));
            let (s, j) = call(&env, Some(&alice), "PATCH", &path, body).await;
            assert_eq!(s, OK, "{j}");
            assert_eq!(get(&env, &alice, &path).await["metadata"], next);
        }
    }
}

#[tokio::test]
async fn a_channel_that_cannot_be_read_is_its_groups_owners_alone() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    join(&env, &chan.g, &bob, "admin").await;
    post(&env, &alice, &chan, text("hi")).await;
    let other = json!({"type": "text", "name": "other", "tier": "public"});
    let channels = format!("/api/groups/{}/channels", chan.g);
    let (s, other) = call(&env, Some(&alice), "POST", &channels, Some(other)).await;
    assert!(s.is_success(), "{other}");
    let follow = Some(json!({"channel": chan.c}));
    let (s, _) = call(&env, Some(&alice), "POST", "/api/me/follows", follow).await;
    assert!(s.is_success());
    let text = r#"{"name":5,"permissions":{"view":["admin"]}}"#;
    set_doc(&env, CHANNEL, &chan.c, text).await;

    let listed = |j: &Value| -> Vec<String> {
        let list = j["channels"].as_array().or(j["items"].as_array()).unwrap();
        list.iter()
            .map(|c| c["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let other = other["id"].as_str().unwrap().to_owned();
    for by in [Some(&bob), None] {
        let (s, j) = call(&env, by, "GET", &channels, None).await;
        assert_eq!(s, OK, "{j}");
        assert_eq!(listed(&j), [other.as_str()]);
        for path in [chan.channel(), chan.messages()] {
            let (s, j) = call(&env, by, "GET", &path, None).await;
            assert!(s.is_client_error(), "{path}: {s} {j}");
        }
    }
    let all = listed(&get(&env, &alice, &channels).await);
    assert!(all.contains(&other) && all.contains(&chan.c), "{all:?}");
    assert_eq!(ids(&get(&env, &alice, &chan.messages()).await).len(), 1);
    let follows = get(&env, &alice, "/api/me/follows").await;
    assert!(follows.to_string().contains(&chan.c), "{follows}");
    for body in [json!({"name": "n"}), json!({})] {
        let (s, p) = call(&env, Some(&alice), "PATCH", &chan.channel(), Some(body)).await;
        assert_problem(s, StatusCode::CONFLICT, &p);
    }
    assert_eq!(doc(&env, CHANNEL, &chan.c).await, text);
    let (s, _) = call(&env, Some(&alice), "DELETE", &chan.channel(), None).await;
    assert!(s.is_success());
}

#[tokio::test]
async fn a_group_that_cannot_be_read_grants_only_its_owner() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    join(&env, &chan.g, &bob, "admin").await;
    let m = post(&env, &alice, &chan, text("hi")).await;
    let m = chan.message(m["id"].as_str().unwrap());
    let body = r#"{"permissions":{"post":["admin"],"manage":["admin"]},"roles":5}"#;
    set_doc(&env, GROUP, &chan.g, body).await;

    let group = format!("/api/groups/{}", chan.g);
    let read = get(&env, &bob, &group).await;
    assert_eq!(read["tier"], "public");
    let none = json!({"post": [], "moderate": [], "manage": []});
    assert_eq!(read["permissions"], none);
    let patch = || Some(json!({"name": "n"}));
    for (method, path, body) in [
        ("POST", chan.messages(), Some(text("no"))),
        ("DELETE", m.clone(), None),
        ("PATCH", group.clone(), patch()),
        ("PATCH", chan.channel(), patch()),
    ] {
        let (s, p) = call(&env, Some(&bob), method, &path, body).await;
        assert_problem(s, StatusCode::FORBIDDEN, &p);
    }
    for body in [patch(), Some(json!({}))] {
        let (s, p) = call(&env, Some(&alice), "PATCH", &group, body).await;
        assert_problem(s, StatusCode::CONFLICT, &p);
    }
    assert_eq!(doc(&env, GROUP, &chan.g).await, body);
    post(&env, &alice, &chan, text("owner")).await;

    // A channel's own entry still applies, for the roles still known.
    let entry = |roles: Value| Some(json!({"permissions": {"post:message": roles}}));
    for (roles, want) in [
        (json!(["admin"]), StatusCode::CREATED),
        (json!(["moderator", "lead"]), StatusCode::FORBIDDEN),
    ] {
        let (s, j) = call(&env, Some(&alice), "PATCH", &chan.channel(), entry(roles)).await;
        assert_eq!(s, OK, "{j}");
        let (s, j) = call(&env, Some(&bob), "POST", &chan.messages(), Some(text("b"))).await;
        assert_eq!(s, want, "{j}");
    }
    let (s, j) = call(&env, Some(&alice), "PATCH", &chan.channel(), patch()).await;
    assert_eq!(s, OK, "{j}");
    let (s, _) = call(&env, Some(&alice), "DELETE", &group, None).await;
    assert!(s.is_success());
}

#[tokio::test]
async fn unreadable_account_metadata_reads_as_none() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let metadata = json!([{"schema": "https://e.example/s", "version": "1", "data": 1}]);
    let put = |m: &Value| json!({"metadata": m});
    let presence = json!({"availability": "away", "metadata": metadata});
    for (method, path, body, kind, field, read) in [
        (
            "PATCH",
            "/api/me/profile",
            put(&metadata),
            "User.filter(.handle == ",
            "profile_metadata",
            "/api/users/alice/profile",
        ),
        (
            "PUT",
            "/api/me/privacy",
            put(&metadata),
            "PrivacySettings.filter(.handle == ",
            "metadata",
            "/api/me/privacy",
        ),
        (
            "PUT",
            "/api/me/presence",
            presence,
            "Presence.filter(.handle == ",
            "metadata",
            "/api/users/alice/presence",
        ),
    ] {
        let (s, j) = call(&env, Some(&alice), method, path, Some(body.clone())).await;
        assert_eq!(s, OK, "{path}: {j}");
        for list in bad_lists() {
            set(&env, Ql::new(kind).str("alice"), field, &list).await;
            let j = get(&env, &alice, read).await;
            assert_eq!(j.get("metadata").cloned().unwrap_or(json!([])), json!([]));
            get(&env, &alice, "/api/me").await;
        }
        let (s, j) = call(&env, Some(&alice), method, path, Some(body)).await;
        assert_eq!(s, OK, "{path}: {j}");
        assert_eq!(get(&env, &alice, read).await["metadata"], metadata);
    }
}

/// What decides who may see something is never defaulted.
#[tokio::test]
async fn an_unreadable_actor_list_stays_an_error() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let body = Some(json!({"metadata": []}));
    let (s, _) = call(&env, Some(&alice), "PUT", "/api/me/privacy", body).await;
    assert_eq!(s, OK);
    let row = Ql::new("PrivacySettings.filter(.handle == ").str("alice");
    set(&env, row, "deny_list", "{").await;
    let (s, _) = call(&env, Some(&bob), "GET", "/api/users/alice/profile", None).await;
    assert!(!s.is_success(), "{s}");
}
