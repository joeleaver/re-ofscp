//! DM consent and message requests (spec §6.9; docs/decisions/0030,
//! 0036): the delivery decision, accept and decline, and how writing to
//! someone or becoming their contact is consent.

mod common;

use axum::http::StatusCode;
use common::contacts::{accept, ask, block, event};
use common::dms::{consent, dm, listed, pointer, problem, read, send, sent, settings};
use common::groups::{call, env_with_remotes, local, remote};
use common::schema;
use serde_json::json;

const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

#[tokio::test]
async fn a_stranger_s_dms_are_requests_up_to_the_limit() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let conversation = schema("dm-conversation.json");
    let ca = dm(&carol, &alice);

    // The defaults (`sharedGroups`, `requests`): a stranger's DM is a
    // request, three of them at most.
    for n in 0..3 {
        sent(&env, &carol, &alice, &format!("q{n}"), "hello?").await;
    }
    let entry = listed(&env, &alice, &ca).await.unwrap();
    common::assert_valid(&conversation, &entry);
    assert_eq!(entry["consent"], "request");
    let over = send(&env, &carol, &alice, "q3", "hello??").await;
    problem(&over, FORBIDDEN, "dm_request_pending");
    // A retry of a delivered one is still its message.
    assert_eq!(
        send(&env, &carol, &alice, "q0", "hello?").await.0,
        StatusCode::OK
    );

    // Accepting lets everything through.
    let (s, c) = consent(&env, &alice, &ca, "accept").await;
    assert_eq!(
        (s, &c["consent"]),
        (StatusCode::OK, &json!("accepted")),
        "{c}"
    );
    common::assert_valid(&conversation, &c);
    assert_eq!(c["participants"], json!([alice.actor, carol.actor]));
    for n in 4..8 {
        sent(&env, &carol, &alice, &format!("q{n}"), "thanks").await;
    }

    // Declining refuses the next, as a block would; what was delivered
    // stays readable and listed.
    let (s, c) = consent(&env, &alice, &ca, "decline").await;
    assert_eq!(
        (s, &c["consent"]),
        (StatusCode::OK, &json!("declined")),
        "{c}"
    );
    let refused = send(&env, &carol, &alice, "q8", "?").await;
    problem(&refused, FORBIDDEN, "dm_refused");
    let (s, page) = read(&env, Some(&alice), &ca, "").await;
    assert_eq!(
        (s, page["items"].as_array().unwrap().len()),
        (StatusCode::OK, 7)
    );
    assert_eq!(
        listed(&env, &alice, &ca).await.unwrap()["consent"],
        "declined"
    );
    // Both are idempotent.
    let (s, c) = consent(&env, &alice, &ca, "decline").await;
    assert_eq!((s, &c["consent"]), (StatusCode::OK, &json!("declined")));

    // Recording a pointer is consent, and reverses a decline.
    let (s, c) = pointer(&env, &alice, &ca, json!({"with": carol.actor})).await;
    assert_eq!(
        (s, &c["consent"]),
        (StatusCode::OK, &json!("accepted")),
        "{c}"
    );
    sent(&env, &carol, &alice, "q9", "back again").await;
}

#[tokio::test]
async fn blocks_refusals_and_allow_decide_in_order() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let erin = local(&env, "erin").await;

    // `others: refuse`: a stranger is refused, the same refusal as a
    // block's.
    settings(&env, &alice, "contacts", "refuse").await;
    let stranger = send(&env, &carol, &alice, "s1", "hi").await;
    problem(&stranger, FORBIDDEN, "dm_refused");
    // A contact is inside `allow`, and delivered as accepted.
    assert!(ask(&env, &alice, &bob.actor).await.0.is_success());
    assert!(accept(&env, &bob, &alice.actor).await.0.is_success());
    sent(&env, &bob, &alice, "s2", "hi friend").await;
    let entry = listed(&env, &alice, &dm(&alice, &bob)).await.unwrap();
    assert_eq!(entry["consent"], "accepted");

    // `nobody` keeps out even a contact, unless the conversation is
    // accepted already.
    settings(&env, &alice, "nobody", "refuse").await;
    sent(&env, &bob, &alice, "s3", "still here").await;
    let new = send(&env, &erin, &alice, "s4", "hi").await;
    problem(&new, FORBIDDEN, "dm_refused");

    // `authenticated`: anyone signed, accepted at once.
    settings(&env, &alice, "authenticated", "refuse").await;
    sent(&env, &carol, &alice, "s5", "now?").await;
    let entry = listed(&env, &alice, &dm(&carol, &alice)).await.unwrap();
    assert_eq!(entry["consent"], "accepted");

    // A block comes first, even over an accepted conversation.
    assert!(block(&env, &alice, &bob.actor).await.0.is_success());
    let blocked = send(&env, &bob, &alice, "s6", "hello?").await;
    assert_eq!(same_but_instance(&blocked), same_but_instance(&stranger));
}

/// A refusal without its `instance` (the request's path): every
/// `dm_refused` must otherwise read the same (§6.8).
fn same_but_instance(r: &(StatusCode, serde_json::Value)) -> (StatusCode, serde_json::Value) {
    let mut body = r.1.clone();
    body.as_object_mut().unwrap().remove("instance");
    (r.0, body)
}

#[tokio::test]
async fn writing_to_someone_through_this_provider_is_consent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);

    // Bob's first DM is a request for alice, and his own conversation
    // is accepted, listed with what he sent.
    let m = sent(&env, &bob, &alice, "w1", "hi alice").await;
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "request"
    );
    let mine = listed(&env, &bob, &ab).await.unwrap();
    assert_eq!(mine["consent"], "accepted");
    assert_eq!(mine["lastMessage"]["id"], m["id"]);
    // Alice declines, then writes back herself: accepted again.
    assert_eq!(
        consent(&env, &alice, &ab, "decline").await.0,
        StatusCode::OK
    );
    sent(&env, &alice, &bob, "w2", "sorry, hi").await;
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "accepted"
    );
    sent(&env, &bob, &alice, "w3", "great").await;
}

#[tokio::test]
async fn accept_and_decline_answer_only_for_the_callers_list() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ca = dm(&carol, &alice);
    sent(&env, &carol, &alice, "a1", "hi").await;

    for action in ["accept", "decline"] {
        // Not in the list: another's conversation, one with no messages,
        // a malformed id.
        let theirs = consent(&env, &bob, &ca, action).await;
        problem(&theirs, StatusCode::NOT_FOUND, "not_found");
        let empty = consent(&env, &alice, &dm(&alice, &bob), action).await;
        assert_eq!(empty, theirs);
        let malformed = consent(&env, &alice, "dm_nope", action).await;
        problem(&malformed, StatusCode::NOT_FOUND, "not_found");
        // Local-account endpoints: remote and unsigned callers.
        let path = format!("/api/me/dms/{ca}/{action}");
        let remote_caller = call(&env, Some(&carol), "POST", &path, None).await;
        problem(&remote_caller, FORBIDDEN, "forbidden");
        let unsigned = call(&env, None, "POST", &path, None).await;
        problem(&unsigned, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    // A body sent is ignored.
    let path = format!("/api/me/dms/{ca}/accept");
    let (s, c) = call(&env, Some(&alice), "POST", &path, Some(json!({"x": 1}))).await;
    assert_eq!(
        (s, &c["consent"]),
        (StatusCode::OK, &json!("accepted")),
        "{c}"
    );
}

#[tokio::test]
async fn becoming_contacts_accepts_a_remote_request_even_under_nobody() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);

    // `nobody` keeps out even a contact (rule 3): only the stored state
    // can let carol through.
    settings(&env, &alice, "nobody", "requests").await;
    for n in 0..3 {
        sent(&env, &carol, &alice, &format!("c{n}"), "hi").await;
    }
    let over = send(&env, &carol, &alice, "c3", "hi?").await;
    problem(&over, FORBIDDEN, "dm_request_pending");

    // Alice asks; carol's provider reports carol's acceptance.
    assert_eq!(ask(&env, &alice, &carol.actor).await.0, StatusCode::CREATED);
    let (s, c) = event(&env, &carol, "accept", &carol.actor, &alice.actor).await;
    assert_eq!(
        (s, &c["state"]),
        (StatusCode::OK, &json!("accepted")),
        "{c}"
    );

    assert_eq!(
        listed(&env, &alice, &ca).await.unwrap()["consent"],
        "accepted"
    );
    sent(&env, &carol, &alice, "c3", "hi, friend").await;
}

#[tokio::test]
async fn becoming_contacts_accepts_both_local_users_conversations() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);

    settings(&env, &alice, "nobody", "requests").await;
    sent(&env, &bob, &alice, "b1", "hi").await;
    // A decline is reversed by becoming contacts too (§6.9).
    assert_eq!(
        consent(&env, &alice, &ab, "decline").await.0,
        StatusCode::OK
    );
    problem(
        &send(&env, &bob, &alice, "b2", "?").await,
        FORBIDDEN,
        "dm_refused",
    );

    assert_eq!(ask(&env, &bob, &alice.actor).await.0, StatusCode::CREATED);
    assert_eq!(accept(&env, &alice, &bob.actor).await.0, StatusCode::OK);
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "accepted"
    );
    sent(&env, &bob, &alice, "b2", "hello again").await;

    // Only the acceptance itself is consent: a decline made afterwards
    // stands through a repeated request.
    assert_eq!(
        consent(&env, &alice, &ab, "decline").await.0,
        StatusCode::OK
    );
    assert_eq!(ask(&env, &bob, &alice.actor).await.0, StatusCode::OK);
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "declined"
    );
    problem(
        &send(&env, &bob, &alice, "b3", "?").await,
        FORBIDDEN,
        "dm_refused",
    );
}

#[tokio::test]
async fn a_retried_send_the_recipient_now_refuses_records_nothing() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    sent(&env, &carol, &alice, "r1", "hi").await;

    // As if recording the delivery had failed: alice's entry is gone.
    let store = env.state.dms.store();
    let dm_id = ofscp_core::DmId::parse(&ca).unwrap();
    let entry = store.entry(&alice.id(), &dm_id).await.unwrap().unwrap();
    store.delete_entry(&entry).await.unwrap();
    // Alice blocks carol before carol's client retries.
    assert!(block(&env, &alice, &carol.actor).await.0.is_success());

    // The retry is still its message, but records nothing for alice.
    assert_eq!(
        send(&env, &carol, &alice, "r1", "hi").await.0,
        StatusCode::OK
    );
    assert!(listed(&env, &alice, &ca).await.is_none());
    assert!(store.entry(&alice.id(), &dm_id).await.unwrap().is_none());
}
