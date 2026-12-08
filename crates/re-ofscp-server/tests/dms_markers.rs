//! Read markers on direct conversations (spec §7.7, §7.4; docs/decisions/
//! 0022, 0036): every listed conversation is a scope, keyed by its `dmId`
//! with no `groupId`, its unread count is exact and leaves out the
//! owner's own messages, and a marker for a conversation the caller does
//! not list is ignored as an unknown scope.

mod common;

use common::dms::{consent, dm, sent};
use common::groups::local;
use common::read_markers::{connect, mark, scopes, setup};
use common::{assert_valid, schema};
use re_ofscp_server::read_markers::store::MarkerStore;
use serde_json::{Value, json};

fn id(m: &Value) -> &str {
    m["id"].as_str().unwrap()
}

#[tokio::test]
async fn a_listed_conversation_is_a_scope_with_exact_counts() {
    let (env, alice, bob, chan) = setup().await;
    let ab = dm(&alice, &bob);
    let b1 = sent(&env, &bob, &alice, "k1", "one").await;
    let b2 = sent(&env, &bob, &alice, "k2", "two").await;
    sent(&env, &alice, &bob, "k3", "three").await;
    let b4 = sent(&env, &bob, &alice, "k4", "four").await;

    // Alice's own message is never unread to her; bob has hers to read.
    let dm_scope = |got: Vec<Value>| got.into_iter().find(|s| s["scopeId"] == ab.as_str());
    let mine = dm_scope(scopes(&env, &alice).await).unwrap();
    assert_eq!(mine, json!({"scopeId": ab, "unreadCount": 3}));
    let bobs = dm_scope(scopes(&env, &bob).await).unwrap();
    assert_eq!(bobs, json!({"scopeId": ab, "unreadCount": 1}));
    // The channel scope is listed beside it, with its `groupId`.
    let got = scopes(&env, &alice).await;
    assert!(
        got.iter()
            .any(|s| s["scopeId"] == chan.c.as_str() && s["groupId"] == chan.g.as_str())
    );

    // A marker moves forward, and reaches alice's connections.
    let mut phone = connect(&env, &alice).await;
    phone
        .events_for(std::time::Duration::from_millis(300))
        .await;
    let moved = mark(&env, &alice, &[(&ab, id(&b2))]).await;
    let want = json!({"scopeId": ab, "lastReadMessageId": id(&b2), "unreadCount": 1});
    assert_eq!(moved, std::slice::from_ref(&want));
    let e = phone.event().await;
    assert_eq!(e["type"], "read.updated", "{e}");
    assert_valid(&schema("ws/read-updated.json"), &e);
    assert_eq!(e["data"], json!({ "markers": moved }));
    assert_eq!(dm_scope(scopes(&env, &alice).await), Some(want));
    // Behind it: nothing moves.
    assert!(mark(&env, &alice, &[(&ab, id(&b1))]).await.is_empty());
    let moved = mark(&env, &alice, &[(&ab, id(&b4))]).await;
    assert_eq!(moved[0]["unreadCount"], 0);
}

#[tokio::test]
async fn markers_for_conversations_not_listed_are_ignored() {
    let (env, alice, bob, _) = setup().await;
    let carol = local(&env, "carol").await;
    let ab = dm(&alice, &bob);
    let bc = dm(&bob, &carol);
    let in_ab = sent(&env, &bob, &alice, "n1", "hi").await;
    let in_bc = sent(&env, &bob, &carol, "n2", "hi").await;
    let ac = dm(&alice, &carol);

    // Another's conversation, one alice never had, a malformed `dmId`,
    // and a message of another conversation: each is ignored with 200,
    // as an unknown scope (§7.7).
    let moved = mark(
        &env,
        &alice,
        &[
            (&bc, id(&in_bc)),
            (&ac, id(&in_bc)),
            ("dm_nope", id(&in_ab)),
            (&ab, id(&in_bc)),
            (&ab, "msg_nosuch"),
        ],
    )
    .await;
    assert!(moved.is_empty());
    let store = MarkerStore::new(env.state.db.clone());
    let ids = [ab.clone(), bc.clone(), ac.clone()];
    assert!(
        store
            .for_scopes(&alice.id(), &ids)
            .await
            .unwrap()
            .is_empty()
    );

    // The listed conversation takes the same message's marker.
    assert_eq!(mark(&env, &alice, &[(&ab, id(&in_ab))]).await.len(), 1);
    // A declined request is still listed (§6.9), so still a scope.
    let (s, b) = consent(&env, &carol, &bc, "decline").await;
    assert!(s.is_success(), "{b}");
    let got = scopes(&env, &carol).await;
    assert_eq!(
        got.iter().find(|s| s["scopeId"] == bc.as_str()),
        Some(&json!({"scopeId": bc, "unreadCount": 1})),
        "{got:?}"
    );
    assert_eq!(mark(&env, &carol, &[(&bc, id(&in_bc))]).await.len(), 1);
}
