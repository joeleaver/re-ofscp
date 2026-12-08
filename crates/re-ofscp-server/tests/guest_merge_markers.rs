//! Read markers in a guest merge (§4.8.1, lost-conn/ofscp#68;
//! docs/decisions/0032, *Read markers*): where the guest and the target
//! both have a marker in a channel, the further-forward one is kept, so a
//! merge never marks messages unread again, and the target's connections
//! are told with `read.updated`.

mod common;

use axum::http::StatusCode;
use common::groups::{env_with_remotes, join, local};
use common::read_markers::{connect, mark, posts, scopes};
use common::upgrade::{PASSWORD, account, guest_of, merge};
use serde_json::{Value, json};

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
