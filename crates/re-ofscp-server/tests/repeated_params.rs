//! A query that gives a parameter the endpoint defines more than once is
//! `400`, signed or not (spec §2.5 *Repeated query parameters*). Names are
//! compared after form-urlencoded decoding; other parameters are ignored,
//! repeated or not. The check comes after authentication and after any
//! `404` for a resource that does not exist.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party, create_group, env_with_remotes, group_body, id, local};
use common::messages::{Chan, call, group_and_channel, post, public_channel, text};
use serde_json::{Value, json};

/// Queries that each give a paging parameter twice.
const REPEATS: [&str; 6] = [
    "limit=1&limit=2",
    "limit=1&limit=1",
    "limit=1&%6Cimit=2",
    "%6cimit=1&l%69mit=2",
    "cursor&cursor=",
    "direction=forward&foo=1&direction=backward",
];

/// Queries whose repeats are of parameters no endpoint here defines.
const IGNORED: [&str; 4] = [
    "foo=1&foo=2",
    "LIMIT=1&LIMIT=2&limit=3",
    "limit%20=1&limit%20=2",
    "&&limit=3&&",
];

async fn get(env: &Env, by: Option<&Party>, path: &str, query: &str) -> (StatusCode, Value) {
    call(env, by, "GET", &format!("{path}?{query}"), None).await
}

fn assert_repeated(status: StatusCode, body: &Value, what: &str) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
    assert_eq!(body["errorCode"], "bad_request", "{what}: {body}");
}

/// A public channel of alice's with two messages, the second a reply to the
/// first (`m`), which carries a reaction.
async fn setup() -> (Env, Party, Chan, String) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let m = id(&post(&env, &alice, &chan, text("one")).await);
    let reply = json!({"content": {"text": "two", "mime": "text/plain"}, "parentId": m});
    post(&env, &alice, &chan, reply).await;
    let reaction = chan.reaction(&m, "like");
    let (s, b) = call(
        &env,
        Some(&alice),
        "PUT",
        &reaction,
        Some(json!({"unicode": "+1"})),
    )
    .await;
    assert!(s.is_success(), "{b}");
    (env, alice, chan, m)
}

#[tokio::test]
async fn message_listings_refuse_repeats_signed_or_not() {
    let (env, alice, chan, m) = setup().await;
    for path in [chan.messages(), chan.replies(&m), chan.reactions(&m)] {
        for query in REPEATS {
            for by in [Some(&alice), None] {
                let (s, b) = get(&env, by, &path, query).await;
                assert_repeated(s, &b, &format!("{path}?{query} signed={}", by.is_some()));
            }
        }
        for query in IGNORED {
            let (s, b) = get(&env, Some(&alice), &path, query).await;
            assert_eq!(s, StatusCode::OK, "{path}?{query}: {b}");
        }
    }
}

#[tokio::test]
async fn a_percent_encoded_name_sets_the_parameter() {
    let (env, alice, chan, _) = setup().await;
    let (s, b) = get(&env, Some(&alice), &chan.messages(), "%6Cimit=1").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["items"].as_array().map(Vec::len), Some(1), "{b}");
    let (_, all) = get(&env, Some(&alice), &chan.messages(), "").await;
    assert_eq!(all["items"].as_array().map(Vec::len), Some(2), "{all}");
}

#[tokio::test]
async fn a_missing_resource_is_404_first() {
    let (env, alice, chan, _) = setup().await;
    let nowhere = Chan {
        g: chan.g.clone(),
        c: "doesnotexist".into(),
    };
    for path in [
        nowhere.messages(),
        chan.replies("doesnotexist"),
        chan.reactions("doesnotexist"),
        "/api/groups/doesnotexist/members".into(),
        "/api/groups/doesnotexist/requests".into(),
        "/api/groups/doesnotexist/invites".into(),
    ] {
        let (s, b) = get(&env, Some(&alice), &path, "limit=1&limit=2").await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}: {b}");
    }
}

/// A channel answered as unknown (§11.3) is `404` before its query is read,
/// as is anything under it, for a reader who may not see it.
#[tokio::test]
async fn a_hidden_channel_is_404_first() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let hidden = json!({"type": "text", "tier": "private"});
    let hidden = group_and_channel(&env, &alice, "private", json!({}), hidden).await;
    let m = id(&post(&env, &alice, &hidden, text("hi")).await);
    for path in [hidden.messages(), hidden.replies(&m), hidden.reactions(&m)] {
        for by in [Some(&bob), None] {
            let (s, b) = get(&env, by, &path, "limit=1&limit=2").await;
            let what = format!("{path} signed={}", by.is_some());
            assert_eq!(s, StatusCode::NOT_FOUND, "{what}: {b}");
        }
        // Its owner gets the 400.
        let (s, b) = get(&env, Some(&alice), &path, "limit=1&limit=2").await;
        assert_repeated(s, &b, &path);
    }
}

#[tokio::test]
async fn authentication_comes_first() {
    let (env, _, chan, _) = setup().await;
    for path in [
        format!("/api/groups/{}/members", chan.g),
        format!("/api/groups/{}/requests", chan.g),
        format!("/api/groups/{}/invites", chan.g),
        "/api/me/notifications".into(),
    ] {
        let (s, b) = get(&env, None, &path, "limit=1&limit=2").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{path}: {b}");
    }
}

#[tokio::test]
async fn group_listings_refuse_repeats() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = id(&create_group(&env, &alice, group_body("G", "public")).await);
    for list in ["members", "requests", "invites"] {
        let path = format!("/api/groups/{g}/{list}");
        for query in REPEATS {
            let (s, b) = get(&env, Some(&alice), &path, query).await;
            assert_repeated(s, &b, &format!("{path}?{query}"));
        }
        for query in IGNORED {
            let (s, b) = get(&env, Some(&alice), &path, query).await;
            assert_eq!(s, StatusCode::OK, "{path}?{query}: {b}");
        }
    }
}

#[tokio::test]
async fn notification_endpoints_refuse_repeats_of_their_own_parameters() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let feed = "/api/me/notifications";
    for query in [
        "type=mention&type=reply",
        "type=mention&%74ype=mention",
        "limit=1&limit=2",
        "cursor&cursor",
    ] {
        let (s, b) = get(&env, Some(&alice), feed, query).await;
        assert_repeated(s, &b, &format!("{feed}?{query}"));
    }
    // `direction` is not one of the feed's parameters (§10.1).
    for query in ["direction=forward&direction=backward", "foo=1&foo=2"] {
        let (s, b) = get(&env, Some(&alice), feed, query).await;
        assert_eq!(s, StatusCode::OK, "{feed}?{query}: {b}");
    }

    let settings = "/api/me/notification-settings";
    for query in [
        "scopeType=group&scopeType=group&scopeId=x",
        "scopeType=group&scopeId=x&scope%49d=y",
    ] {
        let (s, b) = call(
            &env,
            Some(&alice),
            "DELETE",
            &format!("{settings}?{query}"),
            None,
        )
        .await;
        assert_repeated(s, &b, &format!("DELETE {settings}?{query}"));
    }
    let once = format!("{settings}?scopeType=group&scopeId=x&foo=1&foo=2");
    let (s, b) = call(&env, Some(&alice), "DELETE", &once, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b, json!({"cleared": false}));
}
