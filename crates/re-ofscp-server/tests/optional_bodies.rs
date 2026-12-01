//! Every route whose request body is optional, on one rule (§2.5,
//! lost-conn/ofscp#50;
//! docs/decisions/0020 *Optional request bodies*): no body and a
//! zero-length body are absent, `{}` is valid, and white space alone is a
//! body that is not JSON, so `400`, like any other malformed one. An invite
//! create's body is the contrast: required, so a zero-length one is `400`.

mod common;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode, header};
use common::groups::{Env, Party, create_group, env_with_remotes, id, join, local};
use common::harness::send;
use common::invites::list_invites;
use common::members::group_with_policy;
use common::messages::{Chan, call, group_and_channel, post, public_channel, request, text};
use common::my_groups::{list, pointer_path};
use common::notifications::{Cast, FEED};
use common::{assert_valid, schema};
use re_ofscp_server::AppState;
use serde_json::{Value, json};

/// How a request carries its body.
#[derive(Debug, Clone, Copy)]
enum Sent {
    /// No body, and no header about one.
    Nothing,
    /// `Content-Length: 0`, with a content type.
    ZeroLength,
    /// A stream that ends without a byte, as an empty chunked body does.
    EmptyStream,
    /// Exactly these bytes.
    Text(&'static str),
}

/// Every way to send no body.
const ABSENT: [Sent; 3] = [Sent::Nothing, Sent::ZeroLength, Sent::EmptyStream];

/// The bodies that do for a request without one.
const ACCEPTED: [Sent; 4] = [ABSENT[0], ABSENT[1], ABSENT[2], Sent::Text("{}")];

/// White space alone, then other bodies that are not JSON.
const REFUSED: [&str; 10] = [
    " ",
    "\n",
    "\r\n",
    "\t",
    " \r\n\t ",
    "{",
    "nonsense",
    "{} {}",
    "{'a': 1}",
    "\u{feff}{}",
];

/// The request `by` signs for `path`, with its body sent as `sent` says.
fn build(env: &Env, by: &Party, method: &str, path: &str, sent: Sent) -> Request<Body> {
    let body = match sent {
        Sent::Text(t) => t,
        _ => "",
    };
    let mut req = request(env, Some(by), method, path, body);
    match sent {
        Sent::Nothing => {
            req.headers_mut().remove(header::CONTENT_TYPE);
        }
        Sent::ZeroLength => {
            req.headers_mut()
                .insert(header::CONTENT_LENGTH, header::HeaderValue::from(0));
        }
        Sent::EmptyStream => {
            *req.body_mut() = Body::from_stream(futures_util::stream::empty::<
                Result<Bytes, std::convert::Infallible>,
            >());
        }
        Sent::Text(_) => {}
    }
    req
}

async fn send_as(
    env: &Env,
    by: &Party,
    method: &str,
    path: &str,
    sent: Sent,
) -> (StatusCode, Value) {
    let (s, j, _, _) = send(&env.app, build(env, by, method, path, sent)).await;
    (s, j)
}

/// Every body of [`REFUSED`] is a schema-valid `400 bad_request` problem.
async fn assert_refused(env: &Env, by: &Party, method: &str, path: &str) {
    let problem = schema("problem-details.json");
    for body in REFUSED {
        let (s, p) = send_as(env, by, method, path, Sent::Text(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{path} {body:?}: {p}");
        assert_eq!(p["errorCode"], "bad_request", "{path} {body:?}: {p}");
        assert_valid(&problem, &p);
    }
}

async fn requests(state: &AppState, g: &str) -> usize {
    state.groups.store.request_count(g, 10).await.unwrap()
}

#[tokio::test]
async fn a_join_body_is_absent_only_when_zero_length() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let g = id(&create_group(
        &env,
        &alice,
        group_with_policy("public", "request", json!({})),
    )
    .await);
    for path in [
        format!("/api/groups/{g}/join"),
        format!("/api/groups/{g}/channels/any/join"),
    ] {
        assert_refused(&env, &bob, "POST", &path).await;
    }
    assert_eq!(requests(&env.state, &g).await, 0, "nothing was recorded");

    for (i, sent) in ACCEPTED.into_iter().enumerate() {
        let who = local(&env, &format!("joiner{i}")).await;
        let path = format!("/api/groups/{g}/join");
        let (s, r) = send_as(&env, &who, "POST", &path, sent).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{sent:?}: {r}");
        assert!(r.get("message").is_none(), "{sent:?}: {r}");
        assert_eq!(requests(&env.state, &g).await, i + 1, "{sent:?}");
    }
}

#[tokio::test]
async fn a_reaction_body_is_absent_only_when_zero_length() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = id(&post(&env, &alice, &chan, text("hi")).await);

    assert_refused(&env, &alice, "PUT", &chan.reaction(&m, "refused")).await;
    let (_, page) = call(&env, Some(&alice), "GET", &chan.reactions(&m), None).await;
    assert_eq!(page["items"], json!([]), "nothing was added");

    for (i, sent) in ACCEPTED.into_iter().enumerate() {
        let path = chan.reaction(&m, &format!("key{i}"));
        for want in [StatusCode::CREATED, StatusCode::OK] {
            let (s, r) = send_as(&env, &alice, "PUT", &path, sent).await;
            assert_eq!(s, want, "{sent:?}: {r}");
            assert!(
                r.get("unicode").is_none() && r.get("image").is_none(),
                "{sent:?}: {r}"
            );
        }
        // A reaction already held does not excuse the body.
        assert_refused(&env, &alice, "PUT", &path).await;
    }
}

#[tokio::test]
async fn a_group_pointer_body_is_absent_only_when_zero_length() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let path = pointer_path("https://b.example/api/groups/grp_9");

    assert_refused(&env, &alice, "PUT", &path).await;
    assert!(list(&env, &alice).await.is_empty(), "nothing was recorded");

    for sent in ACCEPTED {
        let role = Some(json!({"role": "member"}));
        let (s, p) = call(&env, Some(&alice), "PUT", &path, role).await;
        assert_eq!((s, &p["role"]), (StatusCode::OK, &json!("member")), "{p}");
        assert_refused(&env, &alice, "PUT", &path).await;
        assert_eq!(list(&env, &alice).await, vec![p.clone()], "unchanged");
        // Absent, or without a `role`: the hint is kept (lost-conn/ofscp#56).
        let kept = send_as(&env, &alice, "PUT", &path, sent).await;
        assert_eq!(kept, (StatusCode::OK, p), "{sent:?}");

        // A new pointer is recorded without one.
        let (s, _) = call(&env, Some(&alice), "DELETE", &path, None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let (s, p) = send_as(&env, &alice, "PUT", &path, sent).await;
        assert_eq!(s, StatusCode::OK, "{sent:?}: {p}");
        assert!(p.get("role").is_none(), "{sent:?}: {p}");
        assert_eq!(list(&env, &alice).await, vec![p]);
    }
}

#[tokio::test]
async fn an_invite_body_is_required() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let pat = local(&env, "pat").await;
    let g = id(&create_group(
        &env,
        &alice,
        group_with_policy("private", "invite", json!({})),
    )
    .await);
    join(&env, &g, &pat, "member").await;
    let path = format!("/api/groups/{g}/invites");

    assert_refused(&env, &alice, "POST", &path).await;
    for sent in ABSENT {
        let (s, p) = send_as(&env, &alice, "POST", &path, sent).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{sent:?}: {p}");
        assert_eq!(p["errorCode"], "bad_request", "{sent:?}: {p}");
    }
    // `manage` is still checked before the body (decision 0019).
    for sent in REFUSED.map(Sent::Text).into_iter().chain(ABSENT) {
        let (s, p) = send_as(&env, &pat, "POST", &path, sent).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{sent:?}: {p}");
    }
    let (_, page) = list_invites(&env, Some(&alice), &g, "").await;
    assert_eq!(page["items"], json!([]), "nothing was created");

    let (s, i) = send_as(&env, &alice, "POST", &path, Sent::Text("{}")).await;
    assert_eq!(s, StatusCode::CREATED, "{i}");
    assert_eq!(i["role"], "member", "{i}");
    assert!(i.get("maxUses").is_none(), "{i}");
}

#[tokio::test]
async fn a_mark_body_is_absent_only_when_zero_length() {
    let cast = Cast::new().await;
    let env = &cast.env;
    for which in ["seen", "read"] {
        let path = format!("{FEED}/{which}");
        for sent in ACCEPTED {
            let body = text("hello @bob@providera.com");
            post(env, &cast.alice, &cast.chan, body).await;
            // A refused body marks nothing; an accepted one marks the entry.
            assert_refused(env, &cast.bob, "POST", &path).await;
            let (s, r) = send_as(env, &cast.bob, "POST", &path, sent).await;
            assert_eq!(s, StatusCode::OK, "{path} {sent:?}: {r}");
            assert_eq!(r["affected"], 1, "{path} {sent:?}: {r}");
            // Leave none behind for the next case to count.
            let all = Some(json!({}));
            let read = format!("{FEED}/read");
            let (s, r) = call(env, Some(&cast.bob), "POST", &read, all).await;
            assert_eq!(s, StatusCode::OK, "{r}");
        }
    }
}

#[tokio::test]
async fn a_required_body_may_not_be_absent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    for sent in ABSENT {
        let (s, p) = send_as(&env, &alice, "POST", "/api/me/follows", sent).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{sent:?}: {p}");
    }
}

/// §7.1 *Reactions*, order of checks: a malformed body is judged last, after
/// visibility, `react` and the message.
#[tokio::test]
async fn a_malformed_reaction_body_is_judged_after_every_other_check() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let admins = json!({"react": ["admin"]});
    let hidden = json!({"type": "text", "tier": "private", "permissions": admins});
    let hidden = group_and_channel(&env, &alice, "private", json!({}), hidden).await;
    let limited = json!({"type": "text", "tier": "public", "permissions": admins});
    let limited = group_and_channel(&env, &alice, "public", json!({}), limited).await;
    let open = public_channel(&env, &alice).await;
    let in_hidden = id(&post(&env, &alice, &hidden, text("hi")).await);
    let in_limited = id(&post(&env, &alice, &limited, text("hi")).await);
    let in_open = id(&post(&env, &alice, &open, text("hi")).await);
    let gone = id(&post(&env, &alice, &open, text("bye")).await);
    let (s, _) = call(&env, Some(&alice), "DELETE", &open.message(&gone), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let missing = StatusCode::NOT_FOUND;
    let forbidden = StatusCode::FORBIDDEN;
    let bad = StatusCode::BAD_REQUEST;
    let long = "k".repeat(65);
    for (chan, m, want) in [
        // Hidden, where `react` would refuse bob too: still the 404.
        (&hidden, in_hidden.as_str(), missing),
        (&hidden, "msg_nope", missing),
        // Readable, but bob may not react: 403 whether the message exists.
        (&limited, in_limited.as_str(), forbidden),
        (&limited, "msg_nope", forbidden),
        (&open, "msg_nope", missing),
        (&open, gone.as_str(), missing),
        (&open, in_open.as_str(), bad),
    ] {
        for body in REFUSED
            .into_iter()
            .chain(["null", "[]", r#"{"unicode": 5}"#])
        {
            for key in ["up", long.as_str()] {
                let path = chan.reaction(m, key);
                let (s, p) = send_as(&env, &bob, "PUT", &path, Sent::Text(body)).await;
                assert_eq!(s, want, "{path} {body:?}: {p}");
            }
        }
    }
    // The 403 before the message holds with no body at all, too.
    let path = limited.reaction("msg_nope", "up");
    let (s, p) = send_as(&env, &bob, "PUT", &path, Sent::Nothing).await;
    assert_eq!(s, forbidden, "{p}");

    // A hidden channel's answer is the one a missing channel gets.
    let nowhere = Chan {
        g: hidden.g.clone(),
        c: "chn_nope".to_owned(),
    };
    let mut answers = Vec::new();
    for chan in [&hidden, &nowhere] {
        let path = chan.reaction(&in_hidden, "up");
        let (s, p) = send_as(&env, &bob, "PUT", &path, Sent::Text(" ")).await;
        answers.push((s, p["errorCode"].clone(), p["detail"].clone()));
    }
    assert_eq!(answers[0], answers[1]);

    // A remove needs no `react`, only the channel and the message; its key
    // is judged last.
    for (chan, m, key, want) in [
        (&hidden, in_hidden.as_str(), long.as_str(), missing),
        (&limited, "msg_nope", long.as_str(), missing),
        (&limited, in_limited.as_str(), long.as_str(), bad),
        (&limited, in_limited.as_str(), "up", StatusCode::NO_CONTENT),
        (&open, gone.as_str(), "up", StatusCode::NO_CONTENT),
    ] {
        let path = chan.reaction(m, key);
        let (s, p) = send_as(&env, &bob, "DELETE", &path, Sent::Nothing).await;
        assert_eq!(s, want, "{path}: {p}");
    }
}

#[tokio::test]
async fn an_invite_body_is_an_object_without_nulls() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let body = group_with_policy("private", "invite", json!({}));
    let g = id(&create_group(&env, &alice, body).await);
    let path = format!("/api/groups/{g}/invites");
    for body in [
        r#"[null,"member",false,2,null]"#,
        "[]",
        "null",
        r#"{"channelId":null}"#,
        r#"{"role":null}"#,
        r#"{"grantsGuest":null}"#,
        r#"{"maxUses":null}"#,
        r#"{"expiresAt":null}"#,
    ] {
        let (s, p) = send_as(&env, &alice, "POST", &path, Sent::Text(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {p}");
    }
    let (_, page) = list_invites(&env, Some(&alice), &g, "").await;
    assert_eq!(page["items"], json!([]), "nothing was created");
}

#[tokio::test]
async fn marks_refuse_ids_that_are_not_an_array_of_strings() {
    let cast = Cast::new().await;
    let env = &cast.env;
    let body = text("hello @bob@providera.com");
    post(env, &cast.alice, &cast.chan, body).await;
    for which in ["seen", "read"] {
        let path = format!("{FEED}/{which}");
        for body in [r#"{"ids":null}"#, r#"{"ids":"ntf_a"}"#, r#"{"ids":[null]}"#] {
            let (s, p) = send_as(env, &cast.bob, "POST", &path, Sent::Text(body)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{path} {body}: {p}");
        }
        let (_, r) = send_as(env, &cast.bob, "POST", &path, Sent::Text("{}")).await;
        assert_eq!(r["affected"], 1, "{path}: nothing was marked before: {r}");
    }
}

/// Bodies a derived struct would read from an array, each refused.
#[tokio::test]
async fn an_array_is_not_an_object_body() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let pat = local(&env, "pat").await;
    let chan = public_channel(&env, &alice).await;
    join(&env, &chan.g, &pat, "member").await;
    let m = id(&post(&env, &alice, &chan, text("hi")).await);
    let group = format!("/api/groups/{}", chan.g);
    let channels = format!("{group}/channels");
    let member = format!("{group}/members/pat@providera.com");
    let nickname = format!("{member}/display-name");
    let edit = r#"[{"mime":"text/plain","text":"x"},[],[],[],null,null,null]"#;
    for (method, path, body) in [
        (
            "POST",
            "/api/groups",
            r#"["n","d","private","invite",{},[],[]]"#,
        ),
        ("PATCH", &group, r#"["n","d","private","invite",{},[],[]]"#),
        ("POST", &channels, r#"["n","text","public","t",[],{},[]]"#),
        (
            "PATCH",
            &chan.channel(),
            r#"["n","text","public","t",[],{},[]]"#,
        ),
        ("PATCH", &member, r#"["admin"]"#),
        ("PATCH", &nickname, r#"["Pat"]"#),
        ("PATCH", "/api/me/profile", r#"["name",null,"bio",[]]"#),
        ("PUT", "/api/me/presence", r#"["online","hi",[]]"#),
        (
            "PUT",
            "/api/me/privacy",
            r#"["nobody","nobody","nobody",[],[]]"#,
        ),
        ("PATCH", &chan.message(&m), edit),
        // Before visibility (§7.1 *Edits and deletes*, step 1).
        ("PATCH", &chan.message("msg_nope"), edit),
    ] {
        let (s, p) = send_as(&env, &alice, method, path, Sent::Text(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{method} {path}: {p}");
    }
    for (path, body) in [
        (
            "/api/auth/register",
            r#"["newbie","long enough pass","a@b.c","t"]"#,
        ),
        ("/api/auth/login", r#"["alice","long enough pass"]"#),
    ] {
        let req = request(&env, None, "POST", path, body);
        let (s, p, _, _) = send(&env.app, req).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{path}: {p}");
    }
}
