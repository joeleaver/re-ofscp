//! Unit tests for removing dead subscriptions.

use std::time::Duration;

use ofscp_core::Actor;
use serde_json::json;
use tokio::time::Instant;

use super::pending::{Added, Bounds, Pending, Settled, Target, wait};
use super::*;
use crate::db::{Db, DbConfig};

fn row(key: &str, rev: &str, key_id: &str, updated_at: i64) -> StoredSubscription {
    serde_json::from_value(json!({
        "key": key,
        "id": format!("psh_{key}"),
        "owner": "bob@a.example",
        "endpoint": "https://push.example/x",
        "p256dh": "",
        "auth": "",
        "vapid": "v",
        "key_id": key_id,
        "rev": rev,
        "failures": 0,
        "skip_until": 0,
        "updated_at": updated_at,
    }))
    .unwrap()
}

fn bob() -> Actor {
    Actor::parse_canonical("bob@a.example").unwrap()
}

fn bounds() -> Bounds {
    Bounds {
        capacity: 3,
        attempts: 3,
        first_wait: Duration::from_secs(1),
        max_wait: Duration::from_secs(4),
    }
}

#[test]
fn waits_double_from_the_first_up_to_the_longest() {
    let b = bounds();
    let secs = |n| wait(n, &b).as_secs();
    assert_eq!([0, 1, 2, 3, 4, 50].map(secs), [0, 1, 2, 4, 4, 4]);
    assert_eq!(wait(u32::MAX, &Bounds::default()), Duration::from_secs(60));
}

#[test]
fn a_row_is_skipped_until_subscribed_again() {
    let mut p = Pending::new(bounds());
    let now = Instant::now();
    let dead = row("k1", "rev_1", "dk_1", 5);
    assert_eq!(p.add(Target::Row(dead.clone()), 1, now), Added::New);
    assert!(p.skips(&dead));
    // The same endpoint subscribed again since: a new `rev`.
    assert!(!p.skips(&row("k1", "rev_2", "dk_1", 6)));
    assert!(!p.skips(&row("k2", "rev_1", "dk_1", 5)));
    // Found dead again: kept as it is, its wait unchanged.
    assert_eq!(p.add(Target::Row(dead), 1, now), Added::Kept);
    assert_eq!(p.next_due(), Some(now + Duration::from_secs(1)));
}

#[test]
fn a_revoked_key_skips_its_rows_and_no_others() {
    let mut p = Pending::new(bounds());
    let now = Instant::now();
    let key = Target::Revoked {
        owner: bob(),
        key_id: Some("dk_1".to_owned()),
        at_ms: 10,
    };
    assert_eq!(p.add(key, 0, now), Added::New);
    assert_eq!(p.next_due(), Some(now), "tried at once");
    assert!(p.skips(&row("k1", "r", "dk_1", 99)));
    assert!(!p.skips(&row("k2", "r", "dk_2", 1)));
}

#[test]
fn every_key_revoked_covers_later_rows_only_on_the_first_try() {
    let all = Target::Revoked {
        owner: bob(),
        key_id: None,
        at_ms: 10,
    };
    let (old, new) = (row("k1", "r", "dk_1", 10), row("k2", "r", "dk_9", 11));
    assert!(all.covers(&old, true) && all.covers(&new, true));
    assert!(all.covers(&old, false) && !all.covers(&new, false));
    let mut p = Pending::new(bounds());
    p.add(all, 0, Instant::now());
    assert!(p.skips(&old));
    assert!(!p.skips(&new), "a row subscribed since is sent to");
}

#[test]
fn a_failed_try_waits_longer_and_is_given_up_after_its_attempts() {
    let mut p = Pending::new(bounds());
    let now = Instant::now();
    let dead = row("k1", "rev_1", "dk_1", 5);
    p.add(Target::Row(dead.clone()), 1, now);
    assert!(p.take_due(now).is_empty(), "not due before its wait");
    let at = now + Duration::from_secs(1);
    let tries = p.take_due(at);
    assert_eq!(tries.len(), 1);
    assert!(!tries[0].first);
    // Still skipped while it is tried.
    assert!(p.skips(&dead));
    assert!(p.take_due(at).is_empty(), "not tried twice at once");
    assert_eq!(p.settle(&tries[0], false, at), Settled::Again);
    assert_eq!(p.next_due(), Some(at + Duration::from_secs(2)));
    let at = at + Duration::from_secs(2);
    let tries = p.take_due(at);
    assert_eq!(p.settle(&tries[0], false, at), Settled::GaveUp);
    assert!(p.is_empty());
    assert!(!p.skips(&dead));
}

#[test]
fn a_successful_try_ends_the_removal() {
    let mut p = Pending::new(bounds());
    let now = Instant::now();
    p.add(Target::Row(row("k1", "rev_1", "dk_1", 5)), 0, now);
    let tries = p.take_due(now);
    assert!(tries[0].first);
    assert_eq!(p.settle(&tries[0], true, now), Settled::Done);
    assert!(p.is_empty());
}

#[test]
fn a_removal_replaced_while_tried_is_not_settled_by_that_try() {
    let mut p = Pending::new(bounds());
    let now = Instant::now();
    p.add(Target::Row(row("k1", "rev_1", "dk_1", 5)), 0, now);
    let tries = p.take_due(now);
    let again = row("k1", "rev_2", "dk_1", 6);
    assert_eq!(p.add(Target::Row(again.clone()), 1, now), Added::New);
    assert_eq!(p.settle(&tries[0], true, now), Settled::Stale);
    assert!(p.skips(&again));
}

#[test]
fn the_kept_removals_are_bounded_and_stop_at_shutdown() {
    let mut p = Pending::new(bounds());
    let now = Instant::now();
    for k in ["k1", "k2", "k3"] {
        assert_eq!(p.add(Target::Row(row(k, "r", "d", 1)), 1, now), Added::New);
    }
    let fourth = Target::Row(row("k4", "r", "d", 1));
    assert_eq!(p.add(fourth, 1, now), Added::Full);
    // Taking an endpoint's place needs no room.
    let again = Target::Row(row("k1", "r2", "d", 2));
    assert_eq!(p.add(again, 1, now), Added::New);
    assert_eq!(p.stop(), 3);
    assert!(p.is_empty());
    let fifth = Target::Row(row("k5", "r", "d", 1));
    assert_eq!(p.add(fifth, 0, now), Added::Stopped);
}

/// Over a database that never answers: a failed delete is kept, skipped,
/// tried again and given up on; a shutdown drops what is kept.
#[tokio::test]
async fn a_delete_that_keeps_failing_is_retried_then_given_up() {
    let db = Arc::new(Db::new(DbConfig::new("127.0.0.1:9")));
    let store = Arc::new(SubscriptionStore::new(db));
    let removals = Removals::new(
        store,
        Bounds {
            first_wait: Duration::from_millis(10),
            ..bounds()
        },
    );
    let dead = row("k1", "rev_1", "dk_1", 5);
    removals.delete(&dead).await;
    assert_eq!(removals.pending(), 1);
    assert!(removals.skips(&dead));
    assert!(!removals.skips(&row("k1", "rev_2", "dk_1", 6)));
    let deadline = Instant::now() + Duration::from_secs(20);
    while removals.pending() > 0 {
        assert!(Instant::now() < deadline, "the removal is given up");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!removals.skips(&dead));

    removals.revoked(bob(), None, 10);
    assert_eq!(removals.pending(), 1);
    removals.stop();
    assert_eq!(removals.pending(), 0);
    removals.delete(&dead).await;
    assert_eq!(removals.pending(), 0, "none is kept after shutdown");
}
