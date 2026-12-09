//! A conversation on the WebSocket (spec §7.4 *Real-time*, *Typing*;
//! §8.5; §6.9; docs/decisions/0036): `dmId` subscriptions by the
//! participant rule, for local and remote participants alike, their
//! resume, typing as the recipient's consent allows it, and no channel
//! event or notification from a DM.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::dms::{Target, WRITE_PREFIXES, block_of, consent, dm, edit_text, sent};
use common::groups::{Env, Party, env_with_remotes, local, remote};
use common::harness::SIGNED_AT;
use common::schema;
use common::ws::{Client, serve};
use serde_json::{Value, json};

const QUIET: Duration = Duration::from_millis(300);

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

/// Subscribe to `dm_id` (resuming after `since`): every event until quiet.
async fn subscribe(c: &mut Client, dm_id: &str, since: Option<&str>) -> (String, Vec<Value>) {
    let mut data = json!({"channels": [dm_id]});
    if let Some(s) = since {
        data["since"] = json!({ dm_id: s });
    }
    let cmd = c.command("subscribe", data).await;
    (cmd, c.events_for(QUIET).await)
}

/// The `error` answering command `cmd` among `events`.
fn error_for<'a>(events: &'a [Value], cmd: &str) -> &'a Value {
    events
        .iter()
        .find(|e| e["type"] == "error" && e["correlationId"] == cmd)
        .unwrap_or_else(|| panic!("no error for {cmd}: {events:?}"))
}

#[tokio::test]
async fn participants_subscribe_local_or_remote_and_get_one_copy() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ca = dm(&carol, &alice);
    let m = sent(&env, &carol, &alice, "s1", "hello").await;

    // A non-participant, or a malformed `dmId`, is refused as unknown.
    let mut bobs = connect(&env, &bob).await;
    for topic in [ca.as_str(), "dm_nope"] {
        let (cmd, got) = subscribe(&mut bobs, topic, None).await;
        let e = error_for(&got, &cmd);
        common::assert_valid(&schema("ws/error.json"), e);
        assert_eq!(e["data"]["code"], "not_found", "{e}");
        assert_eq!(e["data"]["details"]["channels"], json!([topic]));
    }

    // Alice is subscribed and an implicit recipient: one copy. Carol,
    // remote, connects here directly and hears her own edit.
    let mut alices = connect(&env, &alice).await;
    let (_, got) = subscribe(&mut alices, &ca, None).await;
    assert_eq!(got[0]["type"], "subscribed", "{got:?}");
    let mut carols = connect(&env, &carol).await;
    let (_, got) = subscribe(&mut carols, &ca, None).await;
    assert_eq!(got[0]["data"]["channels"], json!([ca]), "{got:?}");
    let at = Target {
        prefix: WRITE_PREFIXES[0],
        dm_id: &ca,
        message: m["id"].as_str().unwrap(),
    };
    let (s, _) = at
        .call(&env, &carol, "PATCH", "", Some(edit_text("hello!")))
        .await;
    assert_eq!(s, StatusCode::OK);
    for c in [&mut alices, &mut carols] {
        let got = c.events_for(QUIET).await;
        assert_eq!(got.len(), 1, "{got:?}");
        common::assert_valid(&schema("ws/dm-message.json"), &got[0]);
        assert_eq!(got[0]["data"]["message"]["content"]["text"], "hello!");
    }
    // Bob, refused, hears nothing.
    assert!(bobs.silent_for(QUIET).await);
}

#[tokio::test]
async fn a_resume_replays_the_conversation_after_its_cursor() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ca = dm(&carol, &alice);
    let first = sent(&env, &carol, &alice, "t1", "one").await; // t1
    let second = sent(&env, &carol, &alice, "t2", "two").await; // t2
    fn at<'a>(dm_id: &'a str, m: &'a Value) -> Target<'a> {
        Target {
            prefix: WRITE_PREFIXES[1],
            dm_id,
            message: m["id"].as_str().unwrap(),
        }
    }
    let (s, _) = at(&ca, &first)
        .call(&env, &carol, "PATCH", "", Some(edit_text("one!")))
        .await; // t3
    assert_eq!(s, StatusCode::OK);
    let (s, _) = at(&ca, &second)
        .call(&env, &carol, "DELETE", "", None)
        .await; // t4
    assert_eq!(s, StatusCode::NO_CONTENT);

    let mut c = connect(&env, &alice).await;
    let (_, got) = subscribe(&mut c, &ca, Some("t1")).await;
    assert_eq!(got[0]["type"], "subscribed", "{got:?}");
    assert!(got[0]["data"].get("truncated").is_none(), "{got:?}");
    let replay: Vec<_> = got[1..]
        .iter()
        .map(|e| {
            common::assert_valid(&schema("ws/dm-message.json"), e);
            let d = &e["data"];
            (
                d["cursor"].as_str().unwrap().to_owned(),
                d["message"]["id"].as_str().unwrap().to_owned(),
                d["message"]["deletedAt"].is_string(),
            )
        })
        .collect();
    let id = |m: &Value| m["id"].as_str().unwrap().to_owned();
    assert_eq!(
        replay,
        vec![
            ("t2".to_owned(), id(&second), true),
            ("t3".to_owned(), id(&first), false),
            ("t4".to_owned(), id(&second), true),
        ]
    );

    // A cursor past the end, or not this timeline's, is truncated.
    for since in ["t9", "junk"] {
        let mut c = connect(&env, &alice).await;
        let (_, got) = subscribe(&mut c, &ca, Some(since)).await;
        assert_eq!(got.len(), 1, "{since} {got:?}");
        assert_eq!(got[0]["data"]["truncated"], json!([ca]), "{since}");
    }
    // A non-participant's resume, with a cursor that would replay, is
    // refused as an unknown conversation before anything is replayed.
    let mut bobs = connect(&env, &bob).await;
    let (cmd, got) = subscribe(&mut bobs, &ca, Some("t1")).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        error_for(&got, &cmd)["data"]["code"],
        "not_found",
        "{got:?}"
    );
}

#[tokio::test]
async fn typing_goes_as_far_as_the_recipient_s_consent() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let erin = local(&env, "erin").await;
    let ab = dm(&alice, &bob);
    sent(&env, &bob, &alice, "y1", "hi").await;
    let mut alices = connect(&env, &alice).await;
    let mut bobs = connect(&env, &bob).await;
    let start = json!({"channelId": ab});

    // A request's sender types into the void, unanswered.
    bobs.command("typing.start", start.clone()).await;
    bobs.command("typing.stop", start.clone()).await;
    assert!(alices.silent_for(QUIET).await);
    assert!(bobs.silent_for(QUIET).await);

    // Accepted: alice sees it, without subscribing.
    let (s, _) = consent(&env, &alice, &ab, "accept").await;
    assert_eq!(s, StatusCode::OK);
    alices.events_for(QUIET).await;
    let typing = |state: &str| json!({"dmId": ab, "user": bob.actor, "state": state});
    bobs.command("typing.start", start.clone()).await;
    let e = alices.event().await;
    common::assert_valid(&schema("ws/dm-typing.json"), &e);
    assert_eq!(e["data"], typing("start"));
    bobs.command("typing.stop", start.clone()).await;
    assert_eq!(alices.event().await["data"], typing("stop"));
    // Unrefreshed, a start expires after six seconds.
    bobs.command("typing.start", start.clone()).await;
    assert_eq!(alices.event().await["data"], typing("start"));
    assert!(alices.silent_for(Duration::from_secs(4)).await);
    assert_eq!(alices.event().await["data"], typing("stop"));
    // Alice's own typing reaches bob, the other participant.
    alices.command("typing.start", start.clone()).await;
    let e = bobs.event().await;
    assert_eq!(
        (&e["type"], &e["data"]["user"]),
        (&json!("dm.typing"), &json!(alice.actor))
    );
    alices.command("typing.stop", start.clone()).await;
    bobs.event().await;

    // Declined: a start is refused; a stop is never refused, and here
    // ends the indicator it started before the decline silently.
    bobs.command("typing.start", start.clone()).await;
    alices.event().await;
    let (s, _) = consent(&env, &alice, &ab, "decline").await;
    assert_eq!(s, StatusCode::OK);
    alices.events_for(QUIET).await;
    let cmd = bobs.command("typing.start", start.clone()).await;
    let e = bobs.event().await;
    common::assert_valid(&schema("ws/error.json"), &e);
    assert_eq!(
        (&e["correlationId"], &e["data"]["code"]),
        (&json!(cmd), &json!("dm_refused"))
    );
    bobs.command("typing.stop", start.clone()).await;
    assert!(bobs.silent_for(QUIET).await);
    // The dropped indicator neither stops nor expires at alice's.
    assert!(alices.silent_for(Duration::from_secs(7)).await);

    // A non-participant, or a malformed `dmId`, is not found, for a stop
    // too.
    let mut erins = connect(&env, &erin).await;
    for (kind, topic) in [
        ("typing.start", ab.as_str()),
        ("typing.stop", ab.as_str()),
        ("typing.start", "dm_nope"),
    ] {
        let cmd = erins.command(kind, json!({"channelId": topic})).await;
        let e = erins.event().await;
        assert_eq!(
            (&e["correlationId"], &e["data"]["code"]),
            (&json!(cmd), &json!("not_found")),
            "{kind} {topic}"
        );
    }
}

#[tokio::test]
async fn a_blocked_actor_s_typing_is_refused_as_a_decline_is() {
    // §6.8: a block answers `typing.start` with an `error` `dm_refused`,
    // exactly as a refusal for any other reason.
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let erin = local(&env, "erin").await;
    let ab = dm(&alice, &bob);
    let ae = dm(&alice, &erin);
    sent(&env, &bob, &alice, "k1", "hi").await;
    sent(&env, &erin, &alice, "k2", "hi").await;
    let mut alices = connect(&env, &alice).await;
    let mut bobs = connect(&env, &bob).await;
    let mut erins = connect(&env, &erin).await;

    // Bob's conversation was accepted, then alice blocked him; erin's was
    // declined.
    assert_eq!(consent(&env, &alice, &ab, "accept").await.0, StatusCode::OK);
    block_of(&env, &alice, &bob).await;
    assert_eq!(
        consent(&env, &alice, &ae, "decline").await.0,
        StatusCode::OK
    );
    alices.events_for(QUIET).await;

    let cmd = bobs.command("typing.start", json!({"channelId": ab})).await;
    let blocked = bobs.event().await;
    common::assert_valid(&schema("ws/error.json"), &blocked);
    assert_eq!(
        (&blocked["correlationId"], &blocked["data"]["code"]),
        (&json!(cmd), &json!("dm_refused")),
        "{blocked}"
    );
    let cmd = erins
        .command("typing.start", json!({"channelId": ae}))
        .await;
    let declined = erins.event().await;
    assert_eq!(declined["correlationId"], json!(cmd));
    assert_eq!(blocked["type"], declined["type"]);
    assert_eq!(blocked["data"], declined["data"]);
    // Alice sees neither.
    assert!(alices.silent_for(QUIET).await);
}

#[tokio::test]
async fn a_dm_announces_no_channel_event_and_no_notification() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let ca = dm(&carol, &alice);
    let mut alices = connect(&env, &alice).await;

    // A mention of alice, a reply to it, an edit, a reaction, a delete.
    let mut body = common::dms::body("n1", Some(&alice), "hi @alice");
    body["mentions"] = json!([alice.actor]);
    let (s, m) = common::dms::post(&env, Some(&carol), &ca, body).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    let at = Target {
        prefix: WRITE_PREFIXES[0],
        dm_id: &ca,
        message: m["id"].as_str().unwrap(),
    };
    at.call(
        &env,
        &carol,
        "PATCH",
        "",
        Some(edit_text("hi again @alice")),
    )
    .await;
    at.call(&env, &alice, "PUT", "/reactions/like", None).await;
    at.call(&env, &carol, "DELETE", "", None).await;

    let kinds: Vec<_> = alices
        .events_for(QUIET)
        .await
        .into_iter()
        .map(|e| e["type"].as_str().unwrap().to_owned())
        .collect();
    assert!(!kinds.is_empty());
    assert!(
        kinds.iter().all(|k| k.starts_with("dm.")),
        "only DM events: {kinds:?}"
    );
    let (s, page) =
        common::groups::call(&env, Some(&alice), "GET", "/api/me/notifications", None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["items"], json!([]), "{page}");
}

#[tokio::test]
async fn a_dropped_connection_ends_typing_only_where_it_may_still_be_seen() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);
    sent(&env, &bob, &alice, "z1", "hi").await;
    let (s, _) = consent(&env, &alice, &ab, "accept").await;
    assert_eq!(s, StatusCode::OK);
    let mut alices = connect(&env, &alice).await;
    alices.events_for(QUIET).await;
    let start = json!({"channelId": ab});
    let typing = |state: &str| json!({"dmId": ab, "user": bob.actor, "state": state});

    // Still accepted: bob's connection closing stops his indicator.
    let mut bobs = connect(&env, &bob).await;
    bobs.command("typing.start", start.clone()).await;
    assert_eq!(alices.event().await["data"], typing("start"));
    drop(bobs);
    assert_eq!(alices.event().await["data"], typing("stop"));

    // Declined, or blocked, after the start: the automatic stop is
    // checked as a start is, and dropped (as the expiry's would be).
    for refuse in ["decline", "block"] {
        let (s, _) = consent(&env, &alice, &ab, "accept").await;
        assert_eq!(s, StatusCode::OK);
        alices.events_for(QUIET).await;
        let mut bobs = connect(&env, &bob).await;
        bobs.command("typing.start", start.clone()).await;
        assert_eq!(alices.event().await["data"], typing("start"), "{refuse}");
        if refuse == "decline" {
            let (s, _) = consent(&env, &alice, &ab, "decline").await;
            assert_eq!(s, StatusCode::OK);
        } else {
            block_of(&env, &alice, &bob).await;
        }
        alices.events_for(QUIET).await;
        drop(bobs);
        assert!(alices.silent_for(QUIET * 3).await, "{refuse}");
    }
}
