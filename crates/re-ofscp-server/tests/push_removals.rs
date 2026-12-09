//! Removing dead subscriptions when the database fails (docs/decisions/0024,
//! *Dead subscriptions*): a delete that fails is tried again, nothing is
//! pushed to the row meanwhile, and a row subscribed again since is left
//! alone. On a real rhypedb-server, reached through a proxy that loses the
//! delete.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::messages::call;
use common::proxy::Loss;
use common::push::{
    PushCast, UNSUBSCRIBE, mention, quick, rev_of, revoke, second_device, subscriptions, until,
    until_subscriptions,
};
use common::remote_peer::Reply;
use re_ofscp_server::push::Pace;
use serde_json::json;

/// A provider whose failed deletes are tried again after `retry`.
async fn proxied(retry: Duration) -> PushCast {
    PushCast::proxied(Pace {
        removal_retry: retry,
        ..quick()
    })
    .await
}

/// The text of the delete of the row with `rev`: no other query has it.
fn delete_of(rev: &str) -> String {
    format!("\"{rev}\").delete()")
}

#[tokio::test]
async fn a_dead_endpoint_whose_delete_fails_is_not_pushed_to_and_is_deleted_later() {
    let p = proxied(Duration::from_millis(1500)).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let delete = delete_of(&rev_of(&p, "/sub/a").await);
    p.proxy().lose(&delete, Loss::Request);
    p.peer.set("/sub/a", Reply::new(410, ""));
    mention(&p, "one").await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
    assert_eq!(subscriptions(&p).await, 1, "the delete failed");
    assert_eq!(p.push().removals().pending(), 1);
    // Before the retry: the row is there, and skipped.
    mention(&p, "two").await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1, "nothing more is sent");
    until_subscriptions(&p, 0).await;
    assert_eq!(p.proxy().copies(&delete), 1, "deleted by the retry");
    assert_eq!(p.push().removals().pending(), 0);
}

#[tokio::test]
async fn a_subscription_renewed_before_the_retry_is_kept_and_pushed_to() {
    let p = proxied(Duration::from_millis(500)).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    let delete = delete_of(&rev_of(&p, "/sub/a").await);
    p.proxy().lose(&delete, Loss::Request);
    p.peer.set("/sub/a", Reply::new(410, ""));
    mention(&p, "one").await;
    p.flush().await;
    assert_eq!(browser.received(&p.peer).len(), 1);
    // The browser subscribes the endpoint again: a new `rev`.
    p.peer.set("/sub/a", Reply::new(201, ""));
    browser.subscribe(&p.cast.env, &p.cast.bob).await;
    mention(&p, "two").await;
    p.flush().await;
    let pushed = browser.payloads(&p.peer);
    assert_eq!(pushed.len(), 2, "the renewed subscription is pushed to");
    assert_eq!(pushed[1]["body"], "@bob@providera.com two");
    // The retry deletes nothing of it.
    until("the retry", || p.proxy().copies(&delete) == 1).await;
    until("the removal ends", || p.push().removals().pending() == 0).await;
    assert_eq!(subscriptions(&p).await, 1);
    // The renewed row is there.
    rev_of(&p, "/sub/a").await;
}

#[tokio::test]
async fn a_revoked_keys_subscription_whose_delete_fails_is_deleted_later() {
    let p = proxied(Duration::from_millis(300)).await;
    let phone = second_device(&p).await;
    p.browser(&p.cast.bob, "/sub/a").await;
    p.browser(&phone, "/sub/b").await;
    let delete = delete_of(&rev_of(&p, "/sub/a").await);
    p.proxy().lose(&delete, Loss::Request);
    revoke(&p, &phone, &p.cast.bob.key_id).await;
    until("the retry", || p.proxy().copies(&delete) == 1).await;
    until_subscriptions(&p, 1).await;
    // The phone's row is there.
    rev_of(&p, "/sub/b").await;
    until("the removal ends", || p.push().removals().pending() == 0).await;
}

#[tokio::test]
async fn an_unsubscribe_the_database_lost_is_a_503_to_retry() {
    let p = proxied(Duration::from_secs(1)).await;
    let browser = p.browser(&p.cast.bob, "/sub/a").await;
    p.proxy().lose(").delete()", Loss::Request);
    let body = json!({"endpoint": browser.endpoint});
    let (s, _) = call(
        &p.cast.env,
        Some(&p.cast.bob),
        "POST",
        UNSUBSCRIBE,
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    browser.unsubscribe(&p.cast.env, &p.cast.bob).await;
    assert_eq!(subscriptions(&p).await, 0);
}
