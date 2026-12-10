//! DM reactions (spec §7.4 *Reactions*, *Write paths*; §6.9;
//! docs/decisions/0036): either path, the §7.1 order of checks with
//! consent last, a repeated add answered before consent, and
//! `dm.reaction` with the message's id.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::dms::{Target, WRITE_PREFIXES, block_of, consent, dm, problem, read, sent};
use common::groups::{Env, Party, env_with_remotes, local, remote};
use common::harness::SIGNED_AT;
use common::schema;
use common::ws::{Client, serve};
use ofscp_core::DmId;
use re_ofscp_server::dms::inline::INLINE_REACTIONS;
use re_ofscp_server::messages::Scope;
use re_ofscp_types::wire::ReactionPut;
use serde_json::{Value, json};

const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

async fn connect(env: &Env, who: &Party) -> Client {
    let addr = serve(env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.2").await;
    c.authenticate(
        &who.actor,
        &who.key_id,
        &who.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    c
}

async fn events(c: &mut Client) -> Vec<Value> {
    c.events_for(Duration::from_millis(300)).await
}

fn id(m: &Value) -> &str {
    m["id"].as_str().unwrap()
}

#[tokio::test]
async fn participants_react_on_either_path_and_subscribers_hear_it() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ca = dm(&carol, &alice);
    let m = sent(&env, &carol, &alice, "r1", "hello").await;
    let mut alices = connect(&env, &alice).await;
    events(&mut alices).await;
    let reaction = schema("reaction.json");
    let dm_reaction = schema("ws/dm-reaction.json");
    let body = json!({"unicode": "👍"});
    common::assert_valid(&schema("reaction-put-request.json"), &body);

    for prefix in WRITE_PREFIXES {
        let at = Target {
            prefix,
            dm_id: &ca,
            message: id(&m),
        };
        // A non-participant, and a message not held here.
        problem(
            &at.call(&env, &bob, "PUT", "/reactions/like", None).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
        problem(
            &at.call(&env, &bob, "DELETE", "/reactions/like", None).await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
        let missing = Target {
            message: "msg_nope",
            ..at
        };
        problem(
            &missing
                .call(&env, &alice, "PUT", "/reactions/like", None)
                .await,
            StatusCode::NOT_FOUND,
            "not_found",
        );
        // A bad body.
        problem(
            &at.call(
                &env,
                &alice,
                "PUT",
                "/reactions/like",
                Some(json!({"unicode": ""})),
            )
            .await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        );

        // Alice, the recipient, reacts to what carol sent her: only carol's
        // own provider applies carol's consent, so nothing is gated here.
        let (s, r) = at
            .call(&env, &alice, "PUT", "/reactions/like", Some(body.clone()))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{r}");
        common::assert_valid(&reaction, &r);
        // Stored with its message, here: the reference names the message
        // and omits `provider` (§7.1, never another provider's).
        assert_eq!(
            r["reference"],
            json!({"type": "message", "id": id(&m)}),
            "{r}"
        );
        let got = events(&mut alices).await;
        assert_eq!(got.len(), 1, "{got:?}");
        common::assert_valid(&dm_reaction, &got[0]);
        assert_eq!(
            (
                &got[0]["data"]["dmId"],
                &got[0]["data"]["messageId"],
                &got[0]["data"]["state"]
            ),
            (&json!(ca), &json!(id(&m)), &json!("added"))
        );
        assert_eq!(got[0]["data"]["reaction"], r);
        // A repeat answers the reaction held, and emits nothing.
        let (s, again) = at.call(&env, &alice, "PUT", "/reactions/like", None).await;
        assert_eq!((s, &again), (StatusCode::OK, &r));
        assert!(events(&mut alices).await.is_empty());

        // Removing it emits `removed`; a repeat is a silent `204`.
        let (s, _) = at
            .call(&env, &alice, "DELETE", "/reactions/like", None)
            .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let got = events(&mut alices).await;
        assert_eq!(got.len(), 1, "{got:?}");
        common::assert_valid(&dm_reaction, &got[0]);
        assert_eq!(got[0]["data"]["state"], "removed");
        assert_eq!(got[0]["data"]["key"], "like");
        assert_eq!(got[0]["data"]["author"], alice.actor);
        let (s, _) = at
            .call(&env, &alice, "DELETE", "/reactions/like", None)
            .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert!(events(&mut alices).await.is_empty());
    }
}

#[tokio::test]
async fn a_sender_s_reactions_follow_the_recipient_s_consent() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    let m = sent(&env, &carol, &alice, "c1", "hello").await;
    let mut alices = connect(&env, &alice).await;
    events(&mut alices).await;
    let at = |prefix| Target {
        prefix,
        dm_id: &ca,
        message: id(&m),
    };

    // A request's sender may not react, after the key and body rules.
    for prefix in WRITE_PREFIXES {
        problem(
            &at(prefix)
                .call(
                    &env,
                    &carol,
                    "PUT",
                    "/reactions/like",
                    Some(json!({"image": "http://x"})),
                )
                .await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        );
        problem(
            &at(prefix)
                .call(&env, &carol, "PUT", "/reactions/like", None)
                .await,
            FORBIDDEN,
            "dm_request_pending",
        );
    }
    assert!(events(&mut alices).await.is_empty());

    // Accepted, she may.
    let (s, _) = consent(&env, &alice, &ca, "accept").await;
    assert_eq!(s, StatusCode::OK);
    events(&mut alices).await;
    let (s, held) = at(WRITE_PREFIXES[1])
        .call(&env, &carol, "PUT", "/reactions/like", None)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{held}");
    assert_eq!(events(&mut alices).await.len(), 1);

    // Declined, then blocked: a new add is refused, but one she already
    // holds answers `200` with it and emits nothing, whatever consent
    // would decide; she may always remove hers.
    let (s, _) = consent(&env, &alice, &ca, "decline").await;
    assert_eq!(s, StatusCode::OK);
    events(&mut alices).await;
    for refusal in ["decline", "block"] {
        if refusal == "block" {
            block_of(&env, &alice, &carol).await;
            events(&mut alices).await;
        }
        for prefix in WRITE_PREFIXES {
            let (s, again) = at(prefix)
                .call(&env, &carol, "PUT", "/reactions/like", None)
                .await;
            assert_eq!((s, &again), (StatusCode::OK, &held), "{refusal}");
            problem(
                &at(prefix)
                    .call(&env, &carol, "PUT", "/reactions/love", None)
                    .await,
                FORBIDDEN,
                "dm_refused",
            );
        }
        assert!(events(&mut alices).await.is_empty(), "{refusal}");
    }
    let (s, _) = at(WRITE_PREFIXES[0])
        .call(&env, &carol, "DELETE", "/reactions/like", None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let got = events(&mut alices).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["data"]["state"], "removed");
}

#[tokio::test]
async fn history_carries_each_message_s_reactions_by_time() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);
    let m1 = sent(&env, &bob, &alice, "h1", "one").await;
    let m2 = sent(&env, &bob, &alice, "h2", "two").await;
    assert_eq!(consent(&env, &alice, &ab, "accept").await.0, StatusCode::OK);
    let at = Target {
        prefix: "/api/dms",
        dm_id: &ab,
        message: id(&m1),
    };
    // Added later, timed earlier: the order is `createdAt`'s.
    let react = |by: &'static str, secs: i64| {
        let (env, at) = (&env, &at);
        let who = if by == "alice" { &alice } else { &bob };
        async move {
            env.clock.set(SIGNED_AT + time::Duration::seconds(secs));
            let body = json!({"unicode": "\u{1f44d}"});
            let (s, r) = at
                .call(env, who, "PUT", "/reactions/like", Some(body))
                .await;
            assert_eq!(s, StatusCode::CREATED, "{r}");
            r
        }
    };
    let alices = react("alice", 2).await;
    let bobs = react("bob", 1).await;

    let (s, page) = read(&env, Some(&alice), &ab, "").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    common::assert_valid(&schema("messages-page.json"), &page);
    let item = |m: &Value| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == m["id"])
            .unwrap()
            .clone()
    };
    assert_eq!(item(&m1)["reactions"], json!([bobs, alices]));
    // None: omitted.
    assert!(item(&m2).get("reactions").is_none(), "{page}");
}

#[tokio::test]
async fn history_inlines_reactions_by_what_is_held_not_by_the_counter() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);
    let m = sent(&env, &bob, &alice, "c1", "react away").await;
    let scope = Scope::dm(DmId::parse(&ab).unwrap());
    let log = env.state.messages.in_scope(&scope);
    let put = ReactionPut::default();
    // One more reaction than is inlined: the message's counter is past
    // the cap, and so is what it holds.
    for k in 0..=INLINE_REACTIONS {
        log.add_reaction(&alice.id(), id(&m), &format!("k{k}"), Ok(&put), None)
            .await
            .unwrap();
    }
    let inlined = |page: &Value| {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == m["id"])
            .unwrap()
            .get("reactions")
            .map(|r| r.as_array().unwrap().len())
    };
    let (s, page) = read(&env, Some(&alice), &ab, "").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(inlined(&page), None, "{page}");
    // One removed: the counter stays past the cap, but the message holds
    // only as many as are inlined, so they are read and inlined.
    log.remove_reaction(&alice.id(), id(&m), "k0", None)
        .await
        .unwrap();
    let (s, page) = read(&env, Some(&alice), &ab, "").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(inlined(&page), Some(INLINE_REACTIONS), "{page}");
}
