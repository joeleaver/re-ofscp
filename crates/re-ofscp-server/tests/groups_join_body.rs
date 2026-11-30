//! The body of `POST /api/groups/{groupId}/join` (spec §5.7 *Request
//! body*, lost-conn/ofscp#44): what each join policy does with one, on the
//! group route and on its channel alias (§8.2).

mod common;

use axum::http::StatusCode;
use common::accounts::NOW;
use common::groups::{Env, Party, create_group, env_with_remotes, id, join, local, remote};
use common::harness::{send, signed};
use common::members::{group_with_policy, join_http, roster};
use common::{assert_valid, schema, spec_json};
use re_ofscp_server::groups::join_body::MAX_JOIN_MESSAGE;
use re_ofscp_server::groups::member_routes::MEMBER_BODY_LIMIT;
use serde_json::{Value, json};

async fn group(env: &Env, owner: &Party, tier: &str, policy: &str) -> String {
    id(&create_group(env, owner, group_with_policy(tier, policy, json!({}))).await)
}

/// The group route and the channel alias.
fn routes(g: &str) -> [String; 2] {
    [
        format!("/api/groups/{g}/join"),
        format!("/api/groups/{g}/channels/any/join"),
    ]
}

/// `POST path` as `who` with exactly `body`.
async fn post(env: &Env, who: &Party, path: &str, body: &str) -> (StatusCode, Value) {
    let req = signed(&who.key, &who.actor, &who.key_id, "POST", path, body, NOW);
    let (s, j, _, _) = send(&env.app, req).await;
    (s, j)
}

fn assert_bad_request(s: StatusCode, p: &Value, what: &str) {
    assert_eq!(s, StatusCode::BAD_REQUEST, "{what}: {p}");
    assert_eq!(p["errorCode"], json!("bad_request"), "{what}: {p}");
    assert_valid(&schema("problem-details.json"), p);
}

const NOT_JSON: &[&str] = &["nonsense", "{", " ", "\r\n", "{} {}", "{'message': 'hi'}"];

/// JSON that does not match `join-create-request.json`.
fn off_schema() -> Vec<Value> {
    vec![
        spec_json("join-create-request.null-message.invalid.json"),
        json!({ "message": 5 }),
        json!({ "message": ["hi"] }),
        json!({ "message": {} }),
        json!(["hi"]),
        json!("hi"),
        json!(null),
        json!([]),
    ]
}

fn too_long() -> Value {
    json!({ "message": "x".repeat(MAX_JOIN_MESSAGE + 1) })
}

#[tokio::test]
async fn a_body_that_is_not_json_is_400_on_every_join() {
    let rhea = remote("rhea", "providerb.example");
    let env = env_with_remotes(&[&rhea]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    for (tier, policy) in [
        ("public", "open"),
        ("public", "request"),
        ("public", "invite"),
        ("private", "open"),
    ] {
        let g = group(&env, &alice, tier, policy).await;
        for path in routes(&g) {
            for body in NOT_JSON {
                // A stranger, local or remote, and the owner.
                for who in [&bob, &rhea, &alice] {
                    let (s, p) = post(&env, who, &path, body).await;
                    let what = format!("{tier}/{policy} {} {body:?}", who.actor);
                    assert_bad_request(s, &p, &what);
                }
            }
        }
        assert_eq!(roster(&env, &alice, &g).await.len(), 1, "no one joined");
        let store = &env.state.groups.store;
        assert_eq!(store.request_count(&g, 10).await.unwrap(), 0);
    }
    // There is no join to judge without a group.
    let (s, _) = post(&env, &bob, "/api/groups/grp_missing/join", "nonsense").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_join_that_does_not_use_the_body_ignores_any_json() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let open = group(&env, &alice, "group", "open").await;
    let request = group(&env, &alice, "group", "request").await;
    let invite = group(&env, &alice, "public", "invite").await;
    let private = group(&env, &alice, "private", "request").await;
    let mut bodies = off_schema();
    bodies.push(too_long());
    for (i, body) in bodies.iter().enumerate() {
        let who = local(&env, &format!("joiner{i}")).await;
        // Invite-only, by policy or by tier.
        for g in [&invite, &private] {
            let (s, p) = join_http(&env, &who, g, Some(body.clone())).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{body}: {p}");
        }
        // Open: admitted. Then a member already.
        let [path, alias] = routes(&open);
        let (s, m) = post(&env, &who, &path, &body.to_string()).await;
        assert_eq!(s, StatusCode::CREATED, "{body}: {m}");
        let (s, again) = post(&env, &who, &alias, &body.to_string()).await;
        assert_eq!((s, &again), (StatusCode::OK, &m), "{body}");
        // A member of a `request` group too (the owner).
        let (s, o) = join_http(&env, &alice, &request, Some(body.clone())).await;
        assert_eq!(s, StatusCode::OK, "{body}: {o}");
    }
}

/// A private group is invite-only whatever its policy (§5.7), but a member
/// joining it again is answered as a member of any group is.
#[tokio::test]
async fn joining_a_private_group_is_200_for_a_member_and_403_for_an_outsider() {
    let rhea = remote("rhea", "providerb.example");
    let env = env_with_remotes(&[&rhea]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    for policy in ["open", "request", "invite"] {
        let g = group(&env, &alice, "private", policy).await;
        for who in [&bob, &rhea] {
            join(&env, &g, who, "member").await;
        }
        for path in routes(&g) {
            for (who, role) in [(&alice, "owner"), (&bob, "member"), (&rhea, "member")] {
                let (s, m) = post(&env, who, &path, "{}").await;
                assert_eq!(s, StatusCode::OK, "{policy} {path} {}: {m}", who.actor);
                assert_eq!(
                    (&m["user"], &m["role"]),
                    (&json!(who.actor), &json!(role)),
                    "{policy} {path}"
                );
            }
            let (s, p) = post(&env, &carol, &path, "{}").await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{policy} {path}: {p}");
            assert_eq!(p["errorCode"], json!("forbidden"), "{policy} {path}");
            assert_valid(&schema("problem-details.json"), &p);
        }
        assert_eq!(roster(&env, &alice, &g).await.len(), 3, "no one joined");
    }
}

#[tokio::test]
async fn a_request_join_checks_the_body_even_on_a_repeat() {
    let rhea = remote("rhea", "providerb.example");
    let env = env_with_remotes(&[&rhea]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let body_schema = schema("join-create-request.json");
    let jr = schema("join-request.json");
    for body in off_schema() {
        assert!(!body_schema.is_valid(&body), "{body} passes the schema");
    }
    assert!(body_schema.is_valid(&too_long()), "the limit is ours alone");
    let mut bad = off_schema();
    bad.push(too_long());

    let g = group(&env, &alice, "group", "request").await;
    let store = &env.state.groups.store;
    for who in [&bob, &rhea] {
        for path in routes(&g) {
            for body in &bad {
                let (s, p) = post(&env, who, &path, &body.to_string()).await;
                assert_bad_request(s, &p, &body.to_string());
            }
        }
        assert!(
            store
                .pending_request_of(&g, &who.id())
                .await
                .unwrap()
                .is_none()
        );
        let sent = spec_json("join-create-request.sample.json");
        let (s, first) = join_http(&env, who, &g, Some(sent.clone())).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{first}");
        assert_valid(&jr, &first);
        assert_eq!(first["message"], sent["message"]);
        // A repeat is checked as the first was.
        for path in routes(&g) {
            for body in &bad {
                let (s, p) = post(&env, who, &path, &body.to_string()).await;
                assert_bad_request(s, &p, &format!("repeat {body}"));
            }
            // A valid one answers the request as it is.
            for body in ["", "{}", r#"{"message": "another"}"#] {
                let (s, again) = post(&env, who, &path, body).await;
                assert_eq!((s, &again), (StatusCode::ACCEPTED, &first), "{body:?}");
            }
        }
    }
}

#[tokio::test]
async fn a_request_keeps_its_message_as_sent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "group", "request").await;
    let jr = schema("join-request.json");
    // Absent, empty and `{}` bodies, and one with only unknown fields.
    let extra = json!({ "com.example.x": 1 }).to_string();
    for (i, body) in ["", "{}", " {}\n", &extra].into_iter().enumerate() {
        let who = local(&env, &format!("silent{i}")).await;
        let (s, r) = post(&env, &who, &routes(&g)[0], body).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{body:?}: {r}");
        assert_valid(&jr, &r);
        assert!(r.get("message").is_none(), "{body:?}: {r}");
    }
    // Blank is still a message; the limit counts characters, not bytes.
    let longest = "\u{1f389}".repeat(MAX_JOIN_MESSAGE);
    for (i, m) in ["", "   ", " hi ", "a\n\"b\"\\", &longest]
        .into_iter()
        .enumerate()
    {
        let who = local(&env, &format!("talker{i}")).await;
        let (s, r) = join_http(&env, &who, &g, Some(json!({ "message": m }))).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{m:?}: {r}");
        assert_valid(&jr, &r);
        assert_eq!(r["message"], json!(m));
        // And as stored.
        let (_, again) = join_http(&env, &who, &g, None).await;
        assert_eq!(again, r);
    }
}

/// §2.5: the size limit comes before anything the join policy answers.
#[tokio::test]
async fn a_body_over_the_size_limit_is_413() {
    assert_eq!(MEMBER_BODY_LIMIT, 16 * 1024);
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    // Exactly `len` bytes of JSON that matches the schema.
    let sized = |len: usize| {
        let body = format!(r#"{{"x": "{}"}}"#, "x".repeat(len - 9));
        assert_eq!(body.len(), len);
        body
    };
    let store = &env.state.groups.store;
    for (policy, at_limit) in [
        ("request", StatusCode::ACCEPTED),
        ("invite", StatusCode::FORBIDDEN),
    ] {
        let g = group(&env, &alice, "public", policy).await;
        for path in routes(&g) {
            let (s, p) = post(&env, &bob, &path, &sized(MEMBER_BODY_LIMIT + 1)).await;
            assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{policy} {path}: {p}");
            assert_eq!(p["errorCode"], json!("payload_too_large"), "{path}");
            assert_valid(&schema("problem-details.json"), &p);
        }
        assert_eq!(store.request_count(&g, 10).await.unwrap(), 0, "{policy}");
        // The limit itself is allowed.
        for path in routes(&g) {
            let (s, p) = post(&env, &bob, &path, &sized(MEMBER_BODY_LIMIT)).await;
            assert_eq!(s, at_limit, "{policy} {path}: {p}");
        }
    }
}
