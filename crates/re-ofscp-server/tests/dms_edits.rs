//! DM edits and deletes (spec §7.4 *Write paths*, *Edits & deletes*;
//! §6.9; docs/decisions/0036): served alike under `/api/dms` and
//! `/api/federation/dms`, in the order participant, message, author and
//! edit window, body, then consent last.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::dms::{
    Target, WRITE_PREFIXES, block_of, consent, dm, edit_text, listed, problem, sent, settings,
};
use common::groups::{Env, Party, env_with_remotes, local, remote};
use common::harness::SIGNED_AT;
use common::schema;
use common::ws::{Client, serve};
use re_ofscp_server::messages::MESSAGE_EDIT_WINDOW;
use serde_json::{Value, json};

const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const NOT_FOUND: StatusCode = StatusCode::NOT_FOUND;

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

/// Every event but `ping`s, until quiet.
async fn events(c: &mut Client) -> Vec<Value> {
    c.events_for(Duration::from_millis(300)).await
}

fn id(m: &Value) -> &str {
    m["id"].as_str().unwrap()
}

#[tokio::test]
async fn an_author_edits_and_deletes_on_either_path_in_the_order_of_checks() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ca = dm(&carol, &alice);
    sent(&env, &carol, &alice, "seed", "hi").await;
    consent_ok(&env, &alice, &carol, "accept").await;
    let mut alices = connect(&env, &alice).await;
    let message_schema = schema("message.json");
    let dm_message = schema("ws/dm-message.json");
    common::assert_valid(&schema("message-update-request.json"), &edit_text("x"));

    for (n, prefix) in WRITE_PREFIXES.into_iter().enumerate() {
        let m = sent(&env, &carol, &alice, &format!("e{n}"), "first").await;
        events(&mut alices).await;
        let at = Target {
            prefix,
            dm_id: &ca,
            message: id(&m),
        };
        // 1. A non-participant, or a malformed `dmId`: as unknown.
        problem(
            &at.call(&env, &bob, "PATCH", "", Some(edit_text("x"))).await,
            NOT_FOUND,
            "not_found",
        );
        problem(
            &at.call(&env, &bob, "DELETE", "", None).await,
            NOT_FOUND,
            "not_found",
        );
        let malformed = Target {
            dm_id: "dm_nope",
            ..at
        };
        problem(
            &malformed
                .call(&env, &carol, "PATCH", "", Some(edit_text("x")))
                .await,
            NOT_FOUND,
            "not_found",
        );
        // 2. No such message here.
        let missing = Target {
            message: "msg_nope",
            ..at
        };
        for method in ["PATCH", "DELETE"] {
            let got = missing
                .call(&env, &carol, method, "", Some(edit_text("x")))
                .await;
            problem(&got, NOT_FOUND, "not_found");
        }
        // 3. The other participant is not the author: no `moderate` here.
        for method in ["PATCH", "DELETE"] {
            let got = at
                .call(&env, &alice, method, "", Some(edit_text("x")))
                .await;
            problem(&got, FORBIDDEN, "forbidden");
        }
        // 4. The body.
        problem(
            &at.call(&env, &carol, "PATCH", "", Some(json!({}))).await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        );
        assert!(events(&mut alices).await.is_empty());

        // The edit, and its `dm.message` at a new position.
        let (s, edited) = at
            .call(&env, &carol, "PATCH", "", Some(edit_text("second")))
            .await;
        assert_eq!(s, StatusCode::OK, "{edited}");
        common::assert_valid(&message_schema, &edited);
        assert_eq!(edited["content"]["text"], "second");
        let got = events(&mut alices).await;
        assert_eq!(got.len(), 1, "{got:?}");
        common::assert_valid(&dm_message, &got[0]);
        assert_eq!(got[0]["data"]["message"], edited);

        // The delete, and its tombstone; a repeat changes nothing.
        let (s, _) = at.call(&env, &carol, "DELETE", "", None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        let got = events(&mut alices).await;
        assert_eq!(got.len(), 1, "{got:?}");
        common::assert_valid(&dm_message, &got[0]);
        assert!(got[0]["data"]["message"]["deletedAt"].is_string());
        assert_ne!(got[0]["data"]["cursor"], json!(null));
        let (s, _) = at.call(&env, &carol, "DELETE", "", None).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        // A tombstone takes no edit and no reaction; removing one that
        // nobody holds is a no-op.
        problem(
            &at.call(&env, &carol, "PATCH", "", Some(edit_text("x")))
                .await,
            NOT_FOUND,
            "not_found",
        );
        problem(
            &at.call(&env, &alice, "PUT", "/reactions/like", None).await,
            NOT_FOUND,
            "not_found",
        );
        let (s, _) = at
            .call(&env, &alice, "DELETE", "/reactions/like", None)
            .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
        assert!(events(&mut alices).await.is_empty());
    }
}

#[tokio::test]
async fn consent_is_checked_last_and_never_stops_a_delete() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    let early = sent(&env, &carol, &alice, "k0", "early").await;
    let m = sent(&env, &carol, &alice, "k1", "hello").await;
    consent_ok(&env, &alice, &carol, "decline").await;

    for prefix in WRITE_PREFIXES {
        let at = Target {
            prefix,
            dm_id: &ca,
            message: id(&m),
        };
        // The body's `400` comes before the refusal…
        problem(
            &at.call(&env, &carol, "PATCH", "", Some(json!({}))).await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        );
        // …which is the same as a DM's.
        let refused = at
            .call(&env, &carol, "PATCH", "", Some(edit_text("x")))
            .await;
        problem(&refused, FORBIDDEN, "dm_refused");
        common::assert_valid(&schema("problem-details.json"), &refused.1);
    }
    let late = Target {
        prefix: WRITE_PREFIXES[0],
        dm_id: &ca,
        message: id(&early),
    };
    // A delete is never refused: a sender can always retract.
    let (s, _) = late.call(&env, &carol, "DELETE", "", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // A block refuses edits as a decline does, never a delete.
    consent_ok(&env, &alice, &carol, "accept").await;
    block_of(&env, &alice, &carol).await;
    let at = Target {
        prefix: WRITE_PREFIXES[1],
        dm_id: &ca,
        message: id(&m),
    };
    problem(
        &at.call(&env, &carol, "PATCH", "", Some(edit_text("x")))
            .await,
        FORBIDDEN,
        "dm_refused",
    );
    let (s, _) = at.call(&env, &carol, "DELETE", "", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_closed_edit_window_answers_before_consent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);
    let m = sent(&env, &bob, &alice, "w1", "hi").await;
    consent_ok(&env, &alice, &bob, "decline").await;
    let at = Target {
        prefix: WRITE_PREFIXES[1],
        dm_id: &ab,
        message: id(&m),
    };
    problem(
        &at.call(&env, &bob, "PATCH", "", Some(edit_text("x"))).await,
        FORBIDDEN,
        "dm_refused",
    );
    let hour = MESSAGE_EDIT_WINDOW.as_secs() as i64;
    env.clock.set(SIGNED_AT + time::Duration::seconds(hour));
    // Signed at the clock's time now (`common::messages`).
    let path = format!("{}/{ab}/messages/{}", WRITE_PREFIXES[1], id(&m));
    let late = common::messages::call(&env, Some(&bob), "PATCH", &path, Some(edit_text("x"))).await;
    problem(&late, FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn a_request_s_sender_may_edit_past_the_limit() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    let mut last = Value::Null;
    for n in 0..3 {
        last = sent(&env, &carol, &alice, &format!("p{n}"), "hi?").await;
    }
    let over = common::dms::send(&env, &carol, &alice, "p3", "hi??").await;
    problem(&over, FORBIDDEN, "dm_request_pending");
    let at = Target {
        prefix: WRITE_PREFIXES[0],
        dm_id: &ca,
        message: id(&last),
    };
    let (s, edited) = at
        .call(&env, &carol, "PATCH", "", Some(edit_text("hi, sorry")))
        .await;
    assert_eq!(s, StatusCode::OK, "{edited}");
}

/// `who` accepts or declines their conversation with `with`.
async fn consent_ok(env: &Env, who: &Party, with: &Party, action: &str) {
    let (s, c) = consent(env, who, &dm(who, with), action).await;
    assert_eq!(s, StatusCode::OK, "{c}");
}

#[tokio::test]
async fn an_edit_or_a_reaction_inside_allow_accepts_a_stored_request() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let dave = local(&env, "dave").await;
    let erin = local(&env, "erin").await;
    let (ad, ae) = (dm(&alice, &dave), dm(&alice, &erin));
    // Strangers under the defaults: their messages are requests.
    let m = sent(&env, &dave, &alice, "p1", "hi").await;
    let n = sent(&env, &erin, &alice, "p2", "hi").await;
    // Alice widens `allow`; the stored requests stand until a write.
    settings(&env, &alice, "authenticated", "requests").await;
    for c in [&ad, &ae] {
        assert_eq!(listed(&env, &alice, c).await.unwrap()["consent"], "request");
    }
    let mut alices = connect(&env, &alice).await;
    events(&mut alices).await;
    let conversation = |got: &[Value], dm_id: &str| {
        got.iter()
            .map(|e| (&e["type"], &e["data"]["conversation"]))
            .find(|(t, c)| *t == "dm.conversation" && c["id"] == dm_id)
            .map(|(_, c)| c["consent"].clone())
    };

    // Dave's edit goes through as an accepted conversation's (§6.9 rule
    // 3), and makes alice's entry so, as a delivery would.
    let at = Target {
        prefix: "/api/dms",
        dm_id: &ad,
        message: id(&m),
    };
    let (s, b) = at
        .call(&env, &dave, "PATCH", "", Some(edit_text("hi!")))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let got = events(&mut alices).await;
    assert_eq!(conversation(&got, &ad), Some(json!("accepted")), "{got:?}");
    assert_eq!(
        listed(&env, &alice, &ad).await.unwrap()["consent"],
        "accepted"
    );

    // So does erin's reaction.
    let at = Target {
        prefix: "/api/federation/dms",
        dm_id: &ae,
        message: id(&n),
    };
    let like = json!({"unicode": "\u{1f44d}"});
    let (s, b) = at
        .call(&env, &erin, "PUT", "/reactions/like", Some(like))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let got = events(&mut alices).await;
    assert_eq!(conversation(&got, &ae), Some(json!("accepted")), "{got:?}");
    assert_eq!(
        listed(&env, &alice, &ae).await.unwrap()["consent"],
        "accepted"
    );

    // A decline is never reversed: the edit is refused, the entry stays.
    assert_eq!(
        consent(&env, &alice, &ad, "decline").await.0,
        StatusCode::OK
    );
    let at = Target {
        prefix: "/api/dms",
        dm_id: &ad,
        message: id(&m),
    };
    problem(
        &at.call(&env, &dave, "PATCH", "", Some(edit_text("hi?")))
            .await,
        FORBIDDEN,
        "dm_refused",
    );
    assert_eq!(
        listed(&env, &alice, &ad).await.unwrap()["consent"],
        "declined"
    );
}
