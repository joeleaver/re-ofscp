//! How often one actor may change groups (docs/decisions/0026, *Rates*;
//! `groups/edit_rate.rs`), through the HTTP routes: past its burst a
//! change is `429` with the bucket's `Retry-After`, writes nothing, and
//! leaves other actors alone; once the bucket refills, changes go through
//! again. Over a real rhypedb-server.

mod common;

use axum::http::StatusCode;
use common::groups::{call, create_group, env_with_remotes, group_body, id, local, request};
use common::harness::{SIGNED_AT, send};
use re_ofscp_server::groups::edit_rate::PER_ACTOR_BURST;
use serde_json::json;

#[tokio::test]
async fn an_actor_past_its_edit_burst_is_refused_until_it_refills() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    // Creating the group is a change too: one token.
    let gid = id(&create_group(&env, &alice, group_body("G0", "group")).await);
    let path = format!("/api/groups/{gid}");
    for i in 1..PER_ACTOR_BURST {
        let (s, g) = call(
            &env,
            Some(&alice),
            "PATCH",
            &path,
            Some(json!({"name": format!("G{i}")})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "change {i}: {g}");
    }

    let over = json!({"name": "over"});
    let (s, body, _, retry) =
        send(&env.app, request(Some(&alice), "PATCH", &path, Some(&over))).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["errorCode"], "too_many_requests", "{body}");
    let retry: u64 = retry.expect("Retry-After").parse().unwrap();
    assert!(retry >= 1, "{retry}");
    // A channel change is counted in the same bucket.
    let channels = format!("/api/groups/{gid}/channels");
    let (s, before) = call(&env, Some(&alice), "GET", &channels, None).await;
    assert_eq!(s, StatusCode::OK, "{before}");
    let (s, c) = call(
        &env,
        Some(&alice),
        "POST",
        &channels,
        Some(json!({"type": "text"})),
    )
    .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{c}");

    // Nothing was written.
    let (s, after) = call(&env, Some(&alice), "GET", &channels, None).await;
    assert_eq!(s, StatusCode::OK, "{after}");
    assert_eq!(after, before, "the refused channel was not created");
    let (s, g) = call(&env, Some(&alice), "GET", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["name"], format!("G{}", PER_ACTOR_BURST - 1), "{g}");
    // Another actor is not held back.
    create_group(&env, &bob, group_body("B", "group")).await;

    // Once the wait has passed, the next change goes through.
    let later = SIGNED_AT + time::Duration::seconds(i64::try_from(retry).unwrap());
    env.clock.set(later);
    let (s, g) = call(
        &env,
        Some(&alice),
        "PATCH",
        &path,
        Some(json!({"name": "after"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["name"], "after", "{g}");
}
