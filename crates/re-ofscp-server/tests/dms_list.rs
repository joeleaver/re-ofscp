//! A user's conversation list and the conversation reads (spec §7.4
//! *Conversation pointers*, *Listing & reading*, *Non-participants answer
//! as unknown*; docs/decisions/0036).

mod common;

use axum::http::StatusCode;
use common::dms::{block_of, dm, dm_of, ids, list, listed, pointer, problem, read, sent};
use common::groups::{Env, call, env_with_remotes, local, local_guest, remote};
use common::harness::SIGNED_AT;
use common::schema;
use common::ws::denying;
use re_ofscp_types::Authority;
use serde_json::{Value, json};
use time::Duration;

const BAD: StatusCode = StatusCode::BAD_REQUEST;

/// Move the provider's clock to `secs` after the start.
fn at(env: &Env, secs: i64) {
    env.clock.set(SIGNED_AT + Duration::seconds(secs));
}

/// A message `author` sent elsewhere, as a pointer's `lastMessage`.
fn preview(author: &str, id: &str, text: &str) -> Value {
    json!({
        "id": id,
        "author": author,
        "type": "message",
        "content": {"mime": "text/plain", "text": text},
        "attachments": [],
        "createdAt": "2026-01-01T12:00:00Z",
        "metadata": [],
    })
}

#[tokio::test]
async fn the_list_is_newest_first_paged_with_the_newer_last_message() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let response = schema("dm-conversations-response.json");
    let dave = "dave@c.example";

    at(&env, 1);
    let from_carol = sent(&env, &carol, &alice, "l1", "one").await;
    at(&env, 2);
    let from_bob = sent(&env, &bob, &alice, "l2", "two").await;
    at(&env, 3);
    let to_dave = preview(&alice.actor, "msg_on_c", "three");
    let ad = dm_of(&alice.actor, dave);
    let (s, c) = pointer(
        &env,
        &alice,
        &ad,
        json!({"with": dave, "lastMessage": to_dave}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{c}");
    common::assert_valid(&schema("dm-conversation.json"), &c);
    assert_eq!(c["lastMessage"], to_dave);

    let (s, page) = list(&env, &alice, "").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    common::assert_valid(&response, &page);
    let order = [ad.clone(), dm(&alice, &bob), dm(&carol, &alice)];
    assert_eq!(ids(&page), order);
    assert_eq!(page["items"][1]["lastMessage"]["id"], from_bob["id"]);
    assert_eq!(page["items"][2]["lastMessage"]["id"], from_carol["id"]);
    assert_eq!(page["items"][0]["participants"], json!([alice.actor, dave]));

    // One at a time, by cursor.
    let mut seen = Vec::new();
    let mut query = "?limit=1".to_owned();
    loop {
        let (s, page) = list(&env, &alice, &query).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        common::assert_valid(&response, &page);
        seen.extend(ids(&page));
        match page["page"]["nextCursor"].as_str() {
            Some(c) => query = format!("?limit=1&cursor={c}"),
            None => break,
        }
    }
    assert_eq!(seen, order);
    // Another list's cursor is not this one's.
    let (_, bobs) = list(&env, &bob, "?limit=1").await;
    let foreign = bobs["page"]["nextCursor"].as_str().map(str::to_owned);
    if let Some(c) = foreign {
        problem(
            &list(&env, &alice, &format!("?cursor={c}")).await,
            BAD,
            "bad_request",
        );
    }
    problem(
        &list(&env, &alice, "?limit=1&limit=2").await,
        BAD,
        "bad_request",
    );

    // A newer message received wins over the cached preview; a pointer
    // without `lastMessage` changes no preview.
    at(&env, 4);
    let later = sent(&env, &carol, &alice, "l3", "four").await;
    let (s, _) = pointer(
        &env,
        &alice,
        &dm(&carol, &alice),
        json!({"with": carol.actor}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let entry = listed(&env, &alice, &dm(&carol, &alice)).await.unwrap();
    assert_eq!(entry["lastMessage"]["id"], later["id"]);
    at(&env, 5);
    let newer = preview(&alice.actor, "msg_on_b", "five");
    let body = json!({"with": carol.actor, "lastMessage": newer});
    assert_eq!(
        pointer(&env, &alice, &dm(&carol, &alice), body).await.0,
        StatusCode::OK
    );
    let entry = listed(&env, &alice, &dm(&carol, &alice)).await.unwrap();
    assert_eq!(entry["lastMessage"], newer);
    // Remote and unsigned callers.
    let remote_list = call(&env, Some(&carol), "GET", "/api/me/dms", None).await;
    problem(&remote_list, StatusCode::FORBIDDEN, "forbidden");
    let unsigned = call(&env, None, "GET", "/api/me/dms", None).await;
    problem(&unsigned, StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn a_pointer_is_checked_before_it_is_recorded() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ac = dm(&alice, &carol);
    let with = json!({"with": carol.actor});

    for (dm_id, body) in [
        // Malformed, or not the caller's with `with`.
        ("dm_nope".to_owned(), with.clone()),
        (dm_of("bob@providera.com", &carol.actor), with.clone()),
        // `with` the caller, or not canonical, or missing.
        (dm(&alice, &alice), json!({"with": alice.actor})),
        (ac.clone(), json!({"with": "Carol@b.example"})),
        (ac.clone(), json!({"with": "carol@b.example:443"})),
        (ac.clone(), json!({})),
        // `lastMessage` by someone else, or not a message.
        (
            ac.clone(),
            json!({"with": carol.actor, "lastMessage": preview(&carol.actor, "msg_1", "x")}),
        ),
        (
            ac.clone(),
            json!({"with": carol.actor, "lastMessage": {"id": "msg_1"}}),
        ),
    ] {
        problem(
            &pointer(&env, &alice, &dm_id, body).await,
            BAD,
            "bad_request",
        );
    }
    assert_eq!(listed(&env, &alice, &ac).await, None);

    // A guest's pointer to a remote actor: guests are not federated; to a
    // local one it is recorded.
    let guest = local_guest(&env).await;
    let to_carol = json!({"with": carol.actor});
    let refused = pointer(&env, &guest, &dm(&guest, &carol), to_carol).await;
    problem(&refused, StatusCode::FORBIDDEN, "forbidden");
    let to_alice = json!({"with": alice.actor});
    assert_eq!(
        pointer(&env, &guest, &dm(&guest, &alice), to_alice).await.0,
        StatusCode::OK
    );

    // A local-account endpoint. Checked before the policy below, which
    // refuses carol's provider at the signature layer.
    let path = format!("/api/me/dms/{ac}");
    let remote_put = call(
        &env,
        Some(&carol),
        "PUT",
        &path,
        Some(json!({"with": alice.actor})),
    )
    .await;
    problem(&remote_put, StatusCode::FORBIDDEN, "forbidden");
    let unsigned = call(&env, None, "PUT", &path, Some(with.clone())).await;
    problem(&unsigned, StatusCode::UNAUTHORIZED, "unauthorized");

    // Federation policy, after every `400`.
    let policy = env.state.federation.policy();
    policy.install(denying(&Authority::parse_canonical("b.example").unwrap()));
    let denied = pointer(&env, &alice, &ac, with).await;
    problem(&denied, StatusCode::FORBIDDEN, "federation_denied");
    let bad = pointer(&env, &alice, &ac, json!({"with": "Carol@b.example"})).await;
    problem(&bad, BAD, "bad_request");
    assert_eq!(listed(&env, &alice, &ac).await, None);
}

#[tokio::test]
async fn non_participants_get_404_on_every_read_route() {
    let carol = remote("carol", "b.example");
    let dave = remote("dave", "c.example");
    let env = env_with_remotes(&[&carol, &dave]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ca = dm(&carol, &alice);
    let m = sent(&env, &carol, &alice, "n1", "private").await;
    let id = m["id"].as_str().unwrap();
    let routes = [
        String::new(),
        format!("/{id}"),
        format!("/{id}/replies"),
        format!("/{id}/reactions"),
    ];

    // Both participants read it, the remote one too.
    for (who, rest) in [(&alice, &routes[0]), (&carol, &routes[0])] {
        let (s, page) = read(&env, Some(who), &ca, rest).await;
        assert_eq!((s, ids(&page)), (StatusCode::OK, vec![id.to_owned()]));
    }
    let (s, one) = read(&env, Some(&alice), &ca, &routes[1]).await;
    assert_eq!(s, StatusCode::OK);
    common::assert_valid(&schema("message.json"), &one);
    assert_eq!(one, m);
    for rest in &routes[2..] {
        assert_eq!(
            read(&env, Some(&carol), &ca, rest).await.0,
            StatusCode::OK,
            "{rest}"
        );
    }

    // Anyone else, local or remote, gets exactly what a `dmId` nobody
    // knows gets.
    let unknown = dm_of("zed@d.example", "yan@d.example");
    for rest in &routes {
        let want = read(&env, Some(&bob), &unknown, rest).await;
        problem(&want, StatusCode::NOT_FOUND, "not_found");
        for (who, dm_id) in [(&bob, &ca), (&dave, &ca), (&bob, &"dm_nope".to_owned())] {
            let got = read(&env, Some(who), dm_id, rest).await;
            problem(&got, StatusCode::NOT_FOUND, "not_found");
            assert_eq!(got.1["detail"], want.1["detail"], "{rest}");
        }
        let unsigned = read(&env, None, &ca, rest).await;
        problem(&unsigned, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    // A message of another conversation, or none, is `404` too.
    let other = sent(&env, &bob, &alice, "n2", "elsewhere").await;
    let rest = format!("/{}", other["id"].as_str().unwrap());
    problem(
        &read(&env, Some(&carol), &ca, &rest).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    problem(
        &read(&env, Some(&carol), &ca, "/msg_none").await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // The query is checked after the `404`s.
    problem(
        &read(&env, Some(&carol), &ca, "?limit=1&limit=2").await,
        BAD,
        "bad_request",
    );
    let not_yours = read(&env, Some(&bob), &ca, "?limit=1&limit=2").await;
    problem(&not_yours, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn deriving_unknown_dm_ids_is_rate_limited() {
    use re_ofscp_server::dms::participants::MISSES_PER_CALLER_BURST;
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    sent(&env, &carol, &alice, "k1", "hi").await;

    // Each fresh `dmId` misses the miss cache, and costs a token.
    let probe = |i: u32| dm_of(&carol.actor, &format!("probe{i}@a.example"));
    for i in 0..MISSES_PER_CALLER_BURST {
        let (s, b) = read(&env, Some(&carol), &probe(i), "").await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
    }
    let (s, b) = read(&env, Some(&carol), &probe(MISSES_PER_CALLER_BURST), "").await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{b}");
    assert_eq!(b["errorCode"], "too_many_requests", "{b}");
    // A remembered miss and a recorded pair need no derivation.
    assert_eq!(
        read(&env, Some(&carol), &probe(0), "").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        read(&env, Some(&carol), &dm(&carol, &alice), "").await.0,
        StatusCode::OK
    );
    // Another caller has their own tokens.
    let (s, _) = read(
        &env,
        Some(&alice),
        &dm_of(&alice.actor, "nobody@a.example"),
        "",
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // They refill with time.
    at(&env, 60);
    let (s, b) = read(&env, Some(&carol), &probe(MISSES_PER_CALLER_BURST), "").await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{b}");
}

#[tokio::test]
async fn a_pointer_keeps_its_last_message_s_reference_provider() {
    // §7.4 *Conversation pointers*: a `lastMessage.reference.provider` is
    // kept as sent, even naming this provider or no participant's; a
    // non-canonical one is refused (§2.2).
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ac = dm(&alice, &carol);
    for (n, provider) in ["providera.com", "z.example", "b.example"]
        .into_iter()
        .enumerate()
    {
        at(&env, n as i64 + 1);
        let mut last = preview(&alice.actor, &format!("msg_r{n}"), "re");
        last["reference"] = json!({"type": "reply", "id": "msg_parent", "provider": provider});
        let body = json!({"with": carol.actor, "lastMessage": last});
        let (s, c) = pointer(&env, &alice, &ac, body).await;
        assert_eq!(s, StatusCode::OK, "{c}");
        common::assert_valid(&schema("dm-conversation.json"), &c);
        assert_eq!(c["lastMessage"], last, "{provider}");
        let entry = listed(&env, &alice, &ac).await.unwrap();
        assert_eq!(entry["lastMessage"], last, "{provider}");
    }
    let mut last = preview(&alice.actor, "msg_bad", "re");
    last["reference"] = json!({"type": "reply", "id": "msg_parent", "provider": "B.example"});
    let bad = pointer(
        &env,
        &alice,
        &ac,
        json!({"with": carol.actor, "lastMessage": last}),
    )
    .await;
    problem(&bad, BAD, "bad_request");
    let entry = listed(&env, &alice, &ac).await.unwrap();
    assert_eq!(entry["lastMessage"]["id"], "msg_r2");
}

#[tokio::test]
async fn a_blocked_actor_still_reads_the_conversation() {
    // §6.8: a block refuses new writes, never reads.
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    for (who, cid) in [(&bob, "b1"), (&carol, "c1")] {
        let m = sent(&env, who, &alice, cid, "before the block").await;
        let id = m["id"].as_str().unwrap();
        let dm_id = dm(who, &alice);
        block_of(&env, &alice, who).await;
        let (s, page) = read(&env, Some(who), &dm_id, "").await;
        assert_eq!(
            (s, ids(&page)),
            (StatusCode::OK, vec![id.to_owned()]),
            "{page}"
        );
        let (s, one) = read(&env, Some(who), &dm_id, &format!("/{id}")).await;
        assert_eq!((s, &one), (StatusCode::OK, &m));
        for rest in ["replies", "reactions"] {
            let (s, r) = read(&env, Some(who), &dm_id, &format!("/{id}/{rest}")).await;
            assert_eq!(s, StatusCode::OK, "{rest} {r}");
        }
    }
}
