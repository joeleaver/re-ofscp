//! Each call moderation route is gated by its own channel action (§9.6):
//! a channel grant of exactly one of `call:mute`, `call:deafen`,
//! `call:remove`, `call:move` or `call:end` lets that route through and
//! leaves the others refused; a move needs `call:move` in both channels;
//! the subset rule still guards a member target; and `call:move` lets its
//! holder join past `callLimit`.

mod common;

use axum::http::StatusCode;
use common::calls::{World, error_for, participant_event, refused};
use common::groups::call;
use serde_json::{Value, json};

/// Every route a moderator may try on mia.
const ACTIONS: [&str; 5] = [
    "call:mute",
    "call:deafen",
    "call:remove",
    "call:move",
    "call:end",
];

/// Set `permissions` on channel `channel` of the group, as the owner.
async fn grant(w: &World, channel: &str, permissions: Value) {
    let path = format!("/api/groups/{}/channels/{channel}", w.g);
    let body = json!({"permissions": permissions});
    let (s, ch) = call(&w.env, Some(&w.alice), "PATCH", &path, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
}

/// max tries the route gated by `action` on mia (a move goes to `other`).
async fn attempt(w: &World, action: &str, other: &str) -> (StatusCode, Value) {
    let (method, path, body) = match action {
        "call:mute" => (
            "PATCH",
            w.participant_path(&w.mia, ""),
            Some(json!({"serverMuted": true})),
        ),
        "call:deafen" => (
            "PATCH",
            w.participant_path(&w.mia, ""),
            Some(json!({"serverDeafened": true})),
        ),
        "call:remove" => ("DELETE", w.participant_path(&w.mia, ""), None),
        "call:move" => (
            "POST",
            w.participant_path(&w.mia, "/move"),
            Some(json!({"channelId": other})),
        ),
        "call:end" => ("POST", w.path("/call/end"), None),
        other => panic!("no route for {other}"),
    };
    call(&w.env, Some(&w.max), method, &path, body).await
}

/// A channel granting members exactly `action` (and, for a move, the
/// target granting `call:move` too): max, a plain member, is refused every
/// other route, changing nothing, and then allowed `action`.
async fn only(action: &str) {
    let w = World::new().await;
    let other = w.call_channel("two").await;
    let (_alice, mut mia, _max) = w.full_call().await;
    grant(&w, &w.c, json!({ (action): ["member"] })).await;
    if action == "call:move" {
        grant(&w, &other, json!({"call:move": ["member"]})).await;
    }
    let before = w.snapshot(&w.alice).await;
    for refused_action in ACTIONS.iter().filter(|a| **a != action) {
        let (s, p) = attempt(&w, refused_action, &other).await;
        refused(s, &p, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        w.snapshot(&w.alice).await,
        before,
        "a refusal changed the call"
    );

    let (s, p) = attempt(&w, action, &other).await;
    match action {
        "call:mute" | "call:deafen" | "call:move" => assert_eq!(s, StatusCode::OK, "{p}"),
        _ => assert_eq!(s, StatusCode::NO_CONTENT, "{p}"),
    }
    let kind = match action {
        "call:end" => "call.ended",
        "call:move" => "call.moved",
        _ => "call.participant",
    };
    let e = mia.next_of(kind).await;
    match action {
        "call:mute" => assert_eq!(e["data"]["participant"]["serverMuted"], true),
        "call:deafen" => assert_eq!(e["data"]["participant"]["serverDeafened"], true),
        "call:remove" => assert_eq!(e["data"]["reason"], "removed"),
        "call:move" => assert_eq!(e["data"]["call"]["channelId"], other.as_str()),
        _ => assert_eq!(e["data"]["reason"], "ended"),
    }
}

#[tokio::test]
async fn call_mute_alone_allows_only_server_mute() {
    only("call:mute").await;
}

#[tokio::test]
async fn call_deafen_alone_allows_only_server_deafen() {
    only("call:deafen").await;
}

#[tokio::test]
async fn call_remove_alone_allows_only_removal() {
    only("call:remove").await;
}

#[tokio::test]
async fn call_move_alone_allows_only_a_move() {
    only("call:move").await;
}

#[tokio::test]
async fn call_end_alone_allows_only_ending_the_call() {
    only("call:end").await;
}

/// A move needs `call:move` in both channels (§9.6): max holding it in
/// the source only, or in the target only, is refused and nothing moves.
#[tokio::test]
async fn a_move_needs_call_move_in_both_channels() {
    let w = World::new().await;
    let other = w.call_channel("two").await;
    let (_alice, mut mia, _max) = w.full_call().await;
    let members = json!({"call:move": ["member"]});
    let nobody = json!({"call:move": []});

    grant(&w, &w.c, members.clone()).await;
    let before = w.snapshot(&w.alice).await;
    let (s, p) = attempt(&w, "call:move", &other).await;
    refused(s, &p, StatusCode::FORBIDDEN);

    grant(&w, &w.c, nobody).await;
    grant(&w, &other, members.clone()).await;
    let (s, p) = attempt(&w, "call:move", &other).await;
    refused(s, &p, StatusCode::FORBIDDEN);
    assert_eq!(
        w.snapshot(&w.alice).await,
        before,
        "a refusal moved someone"
    );

    grant(&w, &w.c, members).await;
    let (s, p) = attempt(&w, "call:move", &other).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let moved = mia.next_of("call.moved").await;
    assert_eq!(moved["data"]["call"]["channelId"], other.as_str());
}

/// The subset rule (§9.6, as §5.7) holds against a member target whatever
/// the channel grants: max, a member granted `call:mute`, may mute mia (a
/// member) but not ada, an admin holding permissions max lacks.
#[tokio::test]
async fn a_granted_member_cannot_moderate_an_admin() {
    let w = World::new().await;
    let ada = w.member("ada", "admin").await;
    let (_alice, mut mia, _max) = w.full_call().await;
    let mut ada_conn = w.connect(&ada, "10.2.0.4").await;
    w.join_call(&mut ada_conn, json!({})).await;
    participant_event(&mut mia).await;
    grant(&w, &w.c, json!({"call:mute": ["member"]})).await;

    let mute = json!({"serverMuted": true});
    let path = w.participant_path(&ada, "");
    let (s, p) = call(&w.env, Some(&w.max), "PATCH", &path, Some(mute.clone())).await;
    refused(s, &p, StatusCode::FORBIDDEN);
    let snap = w.snapshot(&w.alice).await;
    let admin = snap["participants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user"] == ada.actor.as_str())
        .cloned()
        .unwrap();
    assert_eq!(admin["serverMuted"], false, "the admin was muted");

    let path = w.participant_path(&w.mia, "");
    let (s, p) = call(&w.env, Some(&w.max), "PATCH", &path, Some(mute)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

/// `call:move` lets its holder join past `callLimit` (§9.6): with the
/// limit at 2 and two in the call, max (a member) is refused `call_full`,
/// while ada (an admin, holding `call:move` through `moderate`) joins, and
/// so does max once the channel grants members `call:move`.
#[tokio::test]
async fn call_move_lets_its_holder_join_past_call_limit() {
    let w = World::new().await;
    let ada = w.member("ada", "admin").await;
    let (s, ch) = call(
        &w.env,
        Some(&w.alice),
        "PATCH",
        &w.path(""),
        Some(json!({"callLimit": 2})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    let mut alice = w.connect(&w.alice, "10.1.6.1").await;
    let mut mia = w.connect(&w.mia, "10.1.6.2").await;
    let mut max = w.connect(&w.max, "10.1.6.3").await;
    let mut ada_conn = w.connect(&ada, "10.1.6.4").await;
    w.join_call(&mut alice, json!({})).await;
    w.join_call(&mut mia, json!({})).await;

    let id = max.command("call.join", w.join_data(json!({}))).await;
    let e = error_for(&mut max, &id).await;
    assert_eq!(
        (&e["data"]["code"], &e["data"]["status"]),
        (&json!("call_full"), &json!(409))
    );

    w.join_call(&mut ada_conn, json!({})).await;
    grant(&w, &w.c, json!({"call:move": ["member"]})).await;
    w.join_call(&mut max, json!({})).await;
    let snap = w.snapshot(&w.alice).await;
    assert_eq!(snap["participants"].as_array().unwrap().len(), 4);
}
