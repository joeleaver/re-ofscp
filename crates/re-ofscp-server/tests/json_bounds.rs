//! Every JSON text a client sends is bounded in depth and free of the
//! decoder's reserved names (docs/decisions/0025): `400` over HTTP,
//! `bad_request` on the WebSocket. What is accepted is stored, and every
//! later read gives it back as it was sent.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, env_with_remotes, local};
use common::harness::SIGNED_AT;
use common::json_text::{MAX_DEPTH, Template, nested};
use common::messages::{Chan, assert_problem, call, post, public_channel, raw, text};
use common::ws::{Client, serve};
use serde_json::{Value, json};

const BAD: StatusCode = StatusCode::BAD_REQUEST;

const CONTENT: &str = r#""content":{"mime":"text/plain","text":"hi"},"#;

/// The answers of `by` sending every refused body of `t` that were no `400`.
async fn wrong(env: &Env, by: &Party, method: &str, path: &str, t: &Template) -> Vec<String> {
    let mut wrong = Vec::new();
    for body in t.refused() {
        let (s, p) = raw(env, Some(by), method, path, &body).await;
        if s != BAD || p["errorCode"] != "bad_request" {
            wrong.push(format!("{method} {path} {body:.160}: {s}"));
        }
    }
    wrong
}

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn a_message_is_bounded_and_reads_back_as_sent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let parent = post(&env, &alice, &chan, text("parent")).await;
    let parent = parent["id"].as_str().unwrap();
    let message = Template::metadata(CONTENT);

    let mut bad = wrong(&env, &alice, "POST", &chan.messages(), &message).await;
    let edit = Template::extra(CONTENT);
    bad.extend(wrong(&env, &alice, "PATCH", &chan.message(parent), &edit).await);
    assert!(bad.is_empty(), "{bad:#?}");

    let reference = format!(r#"{CONTENT}"reference":{{"type":"reply","id":"{parent}"}},"#);
    let message = Template::metadata(&reference);
    let mut sent = Vec::new();
    for value in message.accepted_values() {
        let body = message.with(&value);
        let (s, m) = raw(&env, Some(&alice), "POST", &chan.messages(), &body).await;
        assert_eq!(s, StatusCode::CREATED, "{body:.160}: {m}");
        assert_eq!(m["metadata"][0]["data"], parsed(&value));
        sent.push(m);
    }
    for path in [chan.messages(), chan.replies(parent)] {
        let (s, page) = call(&env, Some(&alice), "GET", &path, None).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        let items = page["items"].as_array().unwrap();
        for m in &sent {
            assert!(items.iter().any(|i| i["metadata"] == m["metadata"]), "{m}");
        }
    }
    // An edit of the deepest keeps it as it is.
    let id = sent[2]["id"].as_str().unwrap();
    let edit = Some(text("edited"));
    let (s, m) = call(&env, Some(&alice), "PATCH", &chan.message(id), edit).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["metadata"], sent[2]["metadata"]);
}

#[tokio::test]
async fn a_bound_is_checked_where_the_syntax_is() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let body = &Template::extra("").refused()[0];
    // Authentication is first.
    let (s, p) = raw(&env, None, "POST", &chan.messages(), body).await;
    assert_problem(s, StatusCode::UNAUTHORIZED, &p);
    // Then the body, whether or not the channel exists.
    let nowhere = Chan {
        g: chan.g.clone(),
        c: "chn_nope".to_owned(),
    };
    for body in ["{", body.as_str()] {
        let (s, p) = raw(&env, Some(&alice), "POST", &nowhere.messages(), body).await;
        assert_problem(s, BAD, &p);
    }
}

/// Of members with the same name the last is used, and all are bounded.
#[tokio::test]
async fn a_replaced_member_is_bounded_too() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let body = |n| format!(r#"{{{CONTENT}"tags":{},"tags":["a"]}}"#, nested(n));
    let (s, p) = raw(&env, Some(&alice), "POST", &chan.messages(), body(64)).await;
    assert_problem(s, BAD, &p);
    let (s, m) = raw(&env, Some(&alice), "POST", &chan.messages(), body(63)).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
}

#[tokio::test]
async fn group_and_channel_bodies_are_bounded_and_read_back_as_sent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let group = format!("/api/groups/{}", chan.g);
    let channels = format!("{group}/channels");
    let new_group = Template::metadata(r#""name":"g","tier":"public","#);
    let new_channel = Template::metadata(r#""type":"text","tier":"public","#);
    let cases = [
        ("POST", "/api/groups".to_owned(), new_group),
        ("PATCH", group, Template::metadata("")),
        ("POST", channels, new_channel),
        ("PATCH", chan.channel(), Template::metadata("")),
    ];
    let mut bad = Vec::new();
    for (method, path, t) in &cases {
        bad.extend(wrong(&env, &alice, method, path, t).await);
    }
    assert!(bad.is_empty(), "{bad:#?}");
    for (method, path, t) in &cases {
        for value in t.accepted_values() {
            let (s, j) = raw(&env, Some(&alice), method, path, t.with(&value)).await;
            assert!(s.is_success(), "{method} {path}: {s} {j}");
            assert_eq!(j["metadata"][0]["data"], parsed(&value));
            let at = match *method {
                "POST" => format!("{path}/{}", j["id"].as_str().unwrap()),
                _ => path.clone(),
            };
            let (s, read) = call(&env, Some(&alice), "GET", &at, None).await;
            assert_eq!(s, StatusCode::OK, "{read}");
            assert_eq!(read["metadata"], j["metadata"]);
        }
    }
}

#[tokio::test]
async fn profile_presence_and_privacy_are_bounded_and_read_back_as_sent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let metadata = Template::metadata("");
    let presence = Template::metadata(r#""availability":"away","#);
    let user = "/api/users/alice";
    let cases = [
        (
            "PATCH",
            "/api/me/profile",
            &metadata,
            format!("{user}/profile"),
        ),
        (
            "PUT",
            "/api/me/presence",
            &presence,
            format!("{user}/presence"),
        ),
        (
            "PUT",
            "/api/me/privacy",
            &metadata,
            "/api/me/privacy".to_owned(),
        ),
    ];
    let mut bad = Vec::new();
    for (method, path, t, _) in &cases {
        bad.extend(wrong(&env, &alice, method, path, t).await);
    }
    assert!(bad.is_empty(), "{bad:#?}");
    for (method, path, t, read) in &cases {
        for value in t.accepted_values() {
            let (s, j) = raw(&env, Some(&alice), method, path, t.with(&value)).await;
            assert_eq!(s, StatusCode::OK, "{method} {path}: {j}");
            let (s, j) = call(&env, Some(&alice), "GET", read, None).await;
            assert_eq!(s, StatusCode::OK, "{j}");
            assert_eq!(j["metadata"][0]["data"], parsed(&value), "{path}");
        }
    }
}

async fn connect(env: &Env, who: &Party) -> Client {
    let addr = serve(env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.2").await;
    let now = SIGNED_AT.unix_timestamp();
    c.authenticate(&who.actor, &who.key_id, &who.key, now).await;
    c
}

/// A `kind` frame with the id `c1` and this `data`.
fn frame(kind: &str, data: &Template) -> Template {
    Template::new(
        &format!(
            r#"{{"id":"c1","type":"{kind}","ts":"2026-01-01T12:00:00Z","data":{}}}"#,
            data.text
        ),
        data.depth + 1,
    )
}

#[tokio::test]
async fn a_frame_is_bounded_and_the_error_names_its_command() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = post(&env, &alice, &chan, text("hi")).await;
    let target = format!(r#""groupId":"{}","channelId":"{}","#, chan.g, chan.c);
    let message = format!(r#"{target}"messageId":{},"#, m["id"]);
    let create = frame(
        "message.create",
        &Template::metadata(&format!("{target}{CONTENT}")),
    );
    let update = frame(
        "message.update",
        &Template::extra(&format!("{message}{CONTENT}")),
    );
    let ping = Template::new(r#"{"id":"c1","type":"ping","x":@,"data":{}}"#, 1);
    let unknown = Template::new(r#"{"id":"c1","type":"x.y","data":@}"#, 1);
    let subscribe = format!(r#""channels":["{}"],"#, chan.c);
    let subscribe = frame("subscribe", &Template::extra(&subscribe));
    let mut c = connect(&env, &alice).await;
    for t in [&create, &update, &ping, &unknown, &subscribe] {
        for frame in t.refused() {
            c.send_raw(&frame).await;
            let e = c.event().await;
            assert_eq!(e["type"], "error", "{frame:.200}: {e}");
            assert_eq!(e["data"]["code"], "bad_request", "{frame:.200}: {e}");
            assert_eq!(e["correlationId"], "c1", "{frame:.200}: {e}");
            let why = e["data"]["message"].as_str().unwrap();
            assert!(why.contains("nested") || why.contains("reserved"), "{why}");
        }
    }
    // What is accepted reaches a reader, live and on resuming.
    let mut reader = connect(&env, &alice).await;
    let data = json!({"channels": [chan.c]});
    reader.command("subscribe", data).await;
    assert_eq!(reader.event().await["type"], "subscribed");
    let values = create.accepted_values();
    for value in &values {
        c.send_raw(&create.with(value)).await;
        for who in [&mut c, &mut reader] {
            let e = who.event().await;
            assert_eq!(e["type"], "message.created", "{e}");
            assert_eq!(e["data"]["message"]["metadata"][0]["data"], parsed(value));
        }
    }
    let mut again = connect(&env, &alice).await;
    let since = json!({"channels": [chan.c], "since": {(chan.c.clone()): "t1"}});
    again.command("subscribe", since).await;
    let mut replayed = Vec::new();
    while replayed.len() < values.len() {
        let e = again.event().await;
        if e["type"] == "message.created" {
            replayed.push(e["data"]["message"]["metadata"][0]["data"].clone());
        }
    }
    let values: Vec<Value> = values.iter().map(|v| parsed(v)).collect();
    assert_eq!(replayed, values);
}

#[tokio::test]
async fn the_first_frame_is_bounded() {
    let env = env_with_remotes(&[]).await;
    let addr = serve(env.app.clone()).await;
    let auth = frame("authenticate", &Template::extra(""));
    assert!(auth.refused()[4].contains(&nested(MAX_DEPTH - 1)));
    for frame in auth.refused() {
        let mut c = Client::connect(addr, "10.0.0.3").await;
        assert_eq!(c.event().await["type"], "auth.challenge");
        c.send_raw(&frame).await;
        let e = c.event().await;
        assert_eq!(e["data"]["code"], "bad_request", "{e}");
        assert_eq!(e["correlationId"], "c1", "{e}");
    }
}
