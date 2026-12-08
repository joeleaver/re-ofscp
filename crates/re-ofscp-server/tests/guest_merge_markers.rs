//! Read markers in a guest merge (§4.8.1, lost-conn/ofscp#68;
//! docs/decisions/0032, *Read markers*): where the guest and the target
//! both have a marker in a channel, the further-forward one is kept, so a
//! merge never marks messages unread again, and the target's connections
//! are told with `read.updated`. The kept marker is recounted against the
//! target's messages, so the guest's messages are the target's own and
//! do not count as unread.

mod common;

use axum::http::StatusCode;
use common::groups::{env_with_remotes, join, local};
use common::guests::call_at;
use common::read_markers::{connect, mark, posts, scopes, unread};
use common::upgrade::{PASSWORD, account, guest_of, merge, say};
use re_ofscp_server::db::Ql;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

/// bob's marker in `scope`: its message id.
fn marker(got: &[Value], scope: &str) -> Value {
    got.iter()
        .find(|s| s["scopeId"] == scope)
        .unwrap_or_else(|| panic!("no scope {scope} in {got:?}"))["lastReadMessageId"]
        .clone()
}

/// A channel of 50 messages by alice, a guest reading to `guest_at` and
/// bob (a full account and member) to `bob_at` (1-based); then the merge.
/// Returns bob's marker after it, the message ids, and what bob's
/// connection was told.
async fn merged(guest_at: usize, bob_at: usize) -> (Value, Vec<String>, Option<Value>) {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let (chan, guest) = guest_of(&env, &alice).await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let ms = posts(&env, &alice, &chan, 50).await;
    mark(&env, &guest, &[(&chan.c, &ms[guest_at - 1])]).await;
    mark(&env, &bob, &[(&chan.c, &ms[bob_at - 1])]).await;
    let mut live = connect(&env, &bob).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let told = live
        .events_for(std::time::Duration::from_millis(500))
        .await
        .into_iter()
        .find(|e| e["type"] == "read.updated");
    (marker(&scopes(&env, &bob).await, &chan.c), ms, told)
}

#[tokio::test]
async fn the_guests_further_marker_wins_over_the_targets() {
    let (bob_now, ms, told) = merged(50, 40).await;
    assert_eq!(bob_now, json!(ms[49]));
    let told = told.expect("bob's connection was told");
    assert_eq!(
        told["data"]["markers"][0]["lastReadMessageId"],
        json!(ms[49]),
        "{told}"
    );
}

#[tokio::test]
async fn the_targets_further_marker_is_kept() {
    let (bob_now, ms, _) = merged(40, 50).await;
    assert_eq!(bob_now, json!(ms[49]));
}

#[derive(serde::Deserialize)]
struct Own {
    own: i64,
}

/// bob's stored `own` count on his marker in `scope`.
async fn own(env: &common::groups::Env, bob: &str, scope: &str) -> i64 {
    let q = Ql::new("ReadMarker.filter(.owner == ")
        .str(bob)
        .raw(" && .scope_id == ")
        .str(scope)
        .raw(")");
    let rows = env.state.db.fetch::<Own>(&q).await.unwrap();
    assert_eq!(rows.len(), 1, "bob has one marker in {scope}");
    rows[0].data.own
}

/// 20 messages by alice, 2 by the guest, 20 more by alice, 3 more by the
/// guest; the guest reading to position `guest_at` and bob to `bob_at`
/// (both alice's messages, 1-based); then the merge. Checks bob's unread
/// count before and after it, and returns bob's stored `own` after it.
async fn counted(guest_at: usize, bob_at: usize) -> i64 {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let (chan, guest) = guest_of(&env, &alice).await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let mut ms = posts(&env, &alice, &chan, 20).await;
    for t in ["g1", "g2"] {
        ms.push(say(&env, &guest, &chan, t, None).await);
    }
    ms.extend(posts(&env, &alice, &chan, 20).await);
    for t in ["g3", "g4", "g5"] {
        ms.push(say(&env, &guest, &chan, t, None).await);
    }
    mark(&env, &guest, &[(&chan.c, &ms[guest_at - 1])]).await;
    mark(&env, &bob, &[(&chan.c, &ms[bob_at - 1])]).await;
    let before = unread(&env, &bob, &chan.c).await;
    assert_eq!(
        before,
        (45 - bob_at) as u64,
        "bob reads the guest's as unread"
    );
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    // Everything after the kept marker is now bob's own.
    assert_eq!(unread(&env, &bob, &chan.c).await, 0);
    own(&env, &bob.actor, &chan.c).await
}

#[tokio::test]
async fn a_moved_marker_counts_the_guests_messages_as_the_targets_own() {
    // The guest's marker (position 42) wins over bob's (30): the two guest
    // messages before it are bob's own now.
    assert_eq!(counted(42, 30).await, 2);
}

#[tokio::test]
async fn a_kept_target_marker_is_recounted_with_the_guests_messages() {
    // bob's marker (42) wins; before the merge he owned none of the
    // messages before it, now the guest's two are his.
    assert_eq!(counted(30, 42).await, 2);
}

#[derive(serde::Deserialize)]
struct Stamp {
    updated_at: String,
}

/// When bob's marker in `scope` last moved, as Unix seconds.
async fn stamped(env: &common::groups::Env, bob: &str, scope: &str) -> i64 {
    let q = Ql::new("ReadMarker.filter(.owner == ")
        .str(bob)
        .raw(" && .scope_id == ")
        .str(scope)
        .raw(")");
    let rows = env.state.db.fetch::<Stamp>(&q).await.unwrap();
    assert_eq!(rows.len(), 1, "bob has one marker in {scope}");
    time::OffsetDateTime::parse(&rows[0].data.updated_at, &Rfc3339)
        .unwrap()
        .unix_timestamp()
}

/// A marker the merge moves forward to the guest's is stamped with when it
/// moved, as an advance is; a marker the merge keeps keeps its stamp.
#[tokio::test]
async fn a_marker_the_merge_moves_is_stamped_with_the_merge() {
    for (guest_at, bob_at, moved) in [(50, 40, true), (40, 50, false)] {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let (chan, guest) = guest_of(&env, &alice).await;
        let bob = account(&env, "bob").await;
        join(&env, &chan.g, &bob, "member").await;
        let ms = posts(&env, &alice, &chan, 50).await;
        mark(&env, &guest, &[(&chan.c, &ms[guest_at - 1])]).await;
        mark(&env, &bob, &[(&chan.c, &ms[bob_at - 1])]).await;
        let marked = stamped(&env, &bob.actor, &chan.c).await;

        let later = "2026-01-01T13:00:00Z";
        let at = time::OffsetDateTime::parse(later, &Rfc3339).unwrap();
        assert!(at.unix_timestamp() > marked);
        env.clock.set(at);
        let body = json!({"handle": "bob", "password": PASSWORD});
        let (s, p) = call_at(&env, &guest, "POST", "/api/me/merge", Some(body), later).await;
        assert_eq!(s, StatusCode::OK, "{p}");

        let want = if moved { at.unix_timestamp() } else { marked };
        assert_eq!(
            stamped(&env, &bob.actor, &chan.c).await,
            want,
            "guest at {guest_at}, bob at {bob_at}"
        );
    }
}
