//! `POST /api/federation/dms/{dmId}/messages` (spec §7.4 *Sending*,
//! *Replies*, §8.3; docs/decisions/0036): who the recipient is, the
//! order of checks, idempotency and replies, each answer validated
//! against the spec's schemas.

mod common;

use axum::http::StatusCode;
use common::contacts::block;
use common::dms::{body, consent, dm, dm_of, post, problem, read, send, sent};
use common::groups::{env_with_remotes, local, local_guest, remote};
use common::schema;
use serde_json::json;

const BAD: StatusCode = StatusCode::BAD_REQUEST;

#[tokio::test]
async fn a_dm_is_stored_for_its_recipient_and_a_retry_answers_the_first() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let message = schema("message.json");
    let create = schema("dm-message-create-request.json");

    // A local sender, with `to`, and a remote one, without it.
    let b = body("c1", Some(&alice), "hi alice");
    common::assert_valid(&create, &b);
    let (s, first) = post(&env, Some(&bob), &dm(&bob, &alice), b.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    common::assert_valid(&message, &first);
    assert_eq!(first["author"], bob.actor);
    assert_eq!(first["type"], "message");
    assert_eq!(first["clientMessageId"], "c1");
    let (s, again) = post(&env, Some(&bob), &dm(&bob, &alice), b).await;
    assert_eq!((s, &again["id"]), (StatusCode::OK, &first["id"]));
    assert_eq!(again["clientMessageId"], "c1");

    let (s, theirs) = post(
        &env,
        Some(&carol),
        &dm(&carol, &alice),
        body("c1", None, "hey"),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{theirs}");
    common::assert_valid(&message, &theirs);
    assert_eq!(theirs["author"], carol.actor);

    // The same key from another author, or in another conversation, is
    // a new message.
    let (s, other) = send(&env, &alice, &bob, "c1", "back at you").await;
    assert_eq!(s, StatusCode::CREATED, "{other}");

    // A `type` in the body is ignored: a DM is a `message`.
    let mut article = body("c2", Some(&alice), "not an article");
    article["type"] = json!("article");
    article["title"] = json!("ignored");
    let (s, m) = post(&env, Some(&bob), &dm(&bob, &alice), article).await;
    assert_eq!(
        (s, &m["type"]),
        (StatusCode::CREATED, &json!("message")),
        "{m}"
    );
}

#[tokio::test]
async fn the_recipient_must_be_a_local_user_who_derives_the_dm_id() {
    let carol = remote("carol", "b.example");
    let dave = remote("dave", "c.example");
    let env = env_with_remotes(&[&carol, &dave]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);

    // Inbox poisoning: a conversation the author is not part of.
    let poison = post(&env, Some(&carol), &ab, body("p1", Some(&alice), "x")).await;
    problem(&poison, BAD, "bad_request");
    let poison = post(&env, Some(&carol), &ab, body("p2", None, "x")).await;
    problem(&poison, BAD, "bad_request");
    // `to` that is not the counterparty the `dmId` names.
    let wrong = post(
        &env,
        Some(&carol),
        &dm(&carol, &alice),
        body("p3", Some(&bob), "x"),
    )
    .await;
    problem(&wrong, BAD, "bad_request");
    // `to` on another provider, or naming no user here.
    let remote_to = post(
        &env,
        Some(&carol),
        &dm(&carol, &dave),
        body("p4", Some(&dave), "x"),
    )
    .await;
    problem(&remote_to, BAD, "bad_request");
    let nobody = dm_of(&carol.actor, "zed@providera.com");
    let mut b = body("p5", None, "x");
    b["to"] = json!("zed@providera.com");
    problem(
        &post(&env, Some(&carol), &nobody, b).await,
        BAD,
        "bad_request",
    );
    problem(
        &post(&env, Some(&carol), &nobody, body("p6", None, "x")).await,
        BAD,
        "bad_request",
    );
    // A non-canonical `to`, and a malformed `dmId`.
    let mut b = body("p7", None, "x");
    b["to"] = json!("Alice@providera.com");
    problem(
        &post(&env, Some(&carol), &dm(&carol, &alice), b).await,
        BAD,
        "bad_request",
    );
    problem(
        &post(&env, Some(&carol), "dm_nope", body("p8", Some(&alice), "x")).await,
        BAD,
        "bad_request",
    );
    // Oneself.
    let me = dm(&alice, &alice);
    problem(
        &post(&env, Some(&alice), &me, body("p9", Some(&alice), "x")).await,
        BAD,
        "bad_request",
    );
    problem(
        &post(&env, Some(&alice), &me, body("p10", None, "x")).await,
        BAD,
        "bad_request",
    );
    // A body without `clientMessageId`.
    let mut b = body("x", Some(&alice), "x");
    b.as_object_mut().unwrap().remove("clientMessageId");
    problem(&post(&env, Some(&bob), &ab, b).await, BAD, "bad_request");

    // Nothing was stored for any of them.
    let (s, page) = read(&env, Some(&alice), &ab, "").await;
    assert_eq!(
        (s, page["items"].as_array().unwrap().len()),
        (StatusCode::OK, 0)
    );

    // Unsigned: `401`.
    let unsigned = post(&env, None, &ab, body("u1", Some(&alice), "x")).await;
    problem(&unsigned, StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn a_guest_takes_dms_from_local_users_only() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let bob = local(&env, "bob").await;
    let guest = local_guest(&env).await;

    let (s, m) = send(&env, &bob, &guest, "g1", "welcome").await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    // A remote author cannot reach a guest (§4.8), with `to` or without.
    let from_remote = send(&env, &carol, &guest, "g2", "hello").await;
    problem(&from_remote, BAD, "bad_request");
    let derived = post(
        &env,
        Some(&carol),
        &dm(&carol, &guest),
        body("g3", None, "x"),
    )
    .await;
    problem(&derived, BAD, "bad_request");
}

#[tokio::test]
async fn the_checks_run_in_the_spec_order() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    let first = sent(&env, &carol, &alice, "o1", "first").await;

    // The duplicate lookup comes before the body's checks: a retry gets
    // the first message whatever else it now says.
    let mut retry = body("o1", Some(&alice), "");
    retry["content"] = json!({"mime": "text/plain"});
    retry["reference"] = json!({"type": "reply", "id": "msg_gone"});
    let (s, m) = post(&env, Some(&carol), &ca, retry).await;
    assert_eq!((s, &m["id"]), (StatusCode::OK, &first["id"]), "{m}");

    // A block refuses, but only after every `400`.
    let (s, b) = block(&env, &alice, &carol.actor).await;
    assert!(s.is_success(), "{b}");
    let mut bad_to = body("o2", None, "x");
    bad_to["to"] = json!("bob@providera.com");
    problem(
        &post(&env, Some(&carol), &ca, bad_to).await,
        BAD,
        "bad_request",
    );
    let mut no_content = body("o3", Some(&alice), "x");
    no_content.as_object_mut().unwrap().remove("content");
    problem(
        &post(&env, Some(&carol), &ca, no_content).await,
        BAD,
        "bad_request",
    );
    let bad_reply = json!({"type": "reply", "id": "msg_none"});
    let mut b = body("o4", Some(&alice), "x");
    b["reference"] = bad_reply;
    problem(&post(&env, Some(&carol), &ca, b).await, BAD, "bad_request");
    let refused = send(&env, &carol, &alice, "o5", "let me in").await;
    problem(&refused, StatusCode::FORBIDDEN, "dm_refused");
    // A retry of a message delivered before the block still answers it.
    let (s, m) = send(&env, &carol, &alice, "o1", "first").await;
    assert_eq!((s, &m["id"]), (StatusCode::OK, &first["id"]), "{m}");
}

#[tokio::test]
async fn replies_name_a_parent_here_or_on_a_participants_provider() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let message = schema("message.json");
    let ca = dm(&carol, &alice);
    let parent = sent(&env, &carol, &alice, "r0", "parent").await;
    let pid = parent["id"].as_str().unwrap();
    // Accepted, so the replies below are not held to the request limit.
    assert_eq!(consent(&env, &alice, &ca, "accept").await.0, StatusCode::OK);

    // A parent held here: by id alone, or naming this provider.
    for (cid, reference) in [
        ("r1", json!({"type": "reply", "id": pid})),
        (
            "r2",
            json!({"type": "reply", "id": pid, "provider": "providera.com"}),
        ),
    ] {
        let mut b = body(cid, Some(&alice), "reply");
        b["reference"] = reference;
        let (s, m) = post(&env, Some(&carol), &ca, b).await;
        assert_eq!(s, StatusCode::CREATED, "{m}");
        common::assert_valid(&message, &m);
        assert_eq!(m["reference"]["id"], pid);
    }
    let (s, page) = read(&env, Some(&alice), &ca, &format!("/{pid}/replies")).await;
    assert_eq!(
        (s, page["items"].as_array().unwrap().len()),
        (StatusCode::OK, 2),
        "{page}"
    );

    // A parent the other participant's provider holds: not looked up,
    // kept with its provider, and listed by `provider`.
    let mut b = body("r3", Some(&alice), "re: what I sent you");
    b["reference"] = json!({"type": "reply", "id": "msg_on_b", "provider": "b.example"});
    let (s, m) = post(&env, Some(&carol), &ca, b).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    common::assert_valid(&message, &m);
    assert_eq!(
        m["reference"],
        json!({"type": "reply", "id": "msg_on_b", "provider": "b.example"})
    );
    let path = "/msg_on_b/replies?provider=b.example";
    let (s, page) = read(&env, Some(&alice), &ca, path).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    common::assert_valid(&schema("messages-page.json"), &page);
    assert_eq!(common::dms::ids(&page), vec![m["id"].as_str().unwrap()]);
    // The same id here is another message, with no replies.
    let (s, _) = read(&env, Some(&alice), &ca, "/msg_on_b/replies").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let bad = read(
        &env,
        Some(&alice),
        &ca,
        "/msg_on_b/replies?provider=B.example",
    )
    .await;
    problem(&bad, BAD, "bad_request");

    // Refused: a third provider, a parent not here, another kind.
    for (cid, reference) in [
        (
            "r4",
            json!({"type": "reply", "id": "msg_x", "provider": "c.example"}),
        ),
        ("r5", json!({"type": "reply", "id": "msg_missing"})),
        ("r6", json!({"type": "message", "id": pid})),
    ] {
        let mut b = body(cid, Some(&alice), "reply");
        b["reference"] = reference;
        problem(&post(&env, Some(&carol), &ca, b).await, BAD, "bad_request");
    }
    // A parent of another conversation is not one of this one.
    let other = sent(&env, &bob, &alice, "r7", "elsewhere").await;
    let mut b = body("r8", Some(&alice), "reply");
    b["reference"] = json!({"type": "reply", "id": other["id"]});
    problem(&post(&env, Some(&carol), &ca, b).await, BAD, "bad_request");
}
