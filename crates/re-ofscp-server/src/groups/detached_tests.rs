//! Unit tests for what group changes run under: the permit, the task and
//! the announcing guard (`detached.rs`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use re_ofscp_types::{Actor, Authority};
use tokio::sync::broadcast::error::TryRecvError;

use super::{News, known_miss};
use crate::db::{Db, DbConfig, DbError};
use crate::groups::ops::GroupError;
use crate::groups::{AccessChange, Groups, MAX_EDITS_AT_ONCE};
use crate::problem::Problem;
use crate::signing::SystemClock;

fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

/// Groups over a database nothing listens on: every query fails at once,
/// as one whose answer was lost would.
fn unreachable() -> Groups {
    Groups::new(
        Authority::parse_canonical("providera.com").unwrap(),
        // Port 9 (discard): refused at once.
        Arc::new(Db::new(DbConfig::new(
            "127.0.0.1:9",
            Authority::parse_canonical("providera.com").unwrap(),
        ))),
        Arc::new(SystemClock),
    )
}

fn member_change(actor: &Actor) -> AccessChange {
    AccessChange::Member {
        group_id: "grp_1".into(),
        actor: actor.clone(),
    }
}

/// Poll `fut` once, as a server does before its client goes away.
async fn poll_once<F: Future + Unpin>(fut: &mut F) {
    std::future::poll_fn(|cx| {
        let _ = Pin::new(&mut *fut).poll(cx);
        Poll::Ready(())
    })
    .await;
}

fn status_and_retry(e: GroupError) -> (StatusCode, Option<String>) {
    let response = Problem::from(e).into_response();
    let retry = response
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_owned());
    (response.status(), retry)
}

#[test]
fn a_dropped_guard_announces_what_it_names() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    drop(groups.guard("grp_1", vec![News::Member(bob.clone()), News::Group]));
    assert_eq!(changes.try_recv(), Ok(member_change(&bob)));
    assert_eq!(
        changes.try_recv(),
        Ok(AccessChange::Group {
            group_id: "grp_1".into()
        })
    );
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

#[test]
fn a_disarmed_guard_announces_nothing() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    groups.guard("grp_1", vec![News::Member(bob)]).disarm();
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

/// Whether a guard settled on `written` (whose answer `true` is a miss)
/// announced.
fn settled_announces(written: Result<bool, DbError>) -> bool {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    groups
        .guard("grp_1", vec![News::Member(bob)])
        .settle(&written, |missed| *missed);
    changes.try_recv().is_ok()
}

#[test]
fn only_a_write_known_to_change_nothing_goes_unannounced() {
    // An answer: as it says.
    assert!(settled_announces(Ok(false)));
    assert!(!settled_announces(Ok(true)));
    // An error that had no effect is a known miss.
    for e in [
        DbError::Conflict("unique".into()),
        DbError::Contended("conflict".into()),
        DbError::Vanished("gone".into()),
    ] {
        assert!(!settled_announces(Err(e)));
    }
    // Any other may have committed.
    for e in [
        DbError::Unavailable("answer lost".into()),
        DbError::Query("rejected".into()),
        DbError::Decode("garbled".into()),
    ] {
        assert!(settled_announces(Err(e)));
    }
}

#[test]
fn a_known_miss_is_a_miss_answered_or_an_error_with_no_effect() {
    let active = |answer: Result<bool, DbError>| !known_miss(&answer, |active| !active);
    assert!(active(Ok(true)));
    assert!(!active(Ok(false)));
    assert!(!active(Err(DbError::Contended("conflict".into()))));
    assert!(!active(Err(DbError::Vanished("gone".into()))));
    assert!(!active(Err(DbError::Conflict("unique".into()))));
    assert!(active(Err(DbError::Unavailable("answer lost".into()))));
    assert!(active(Err(DbError::Query("rejected".into()))));
    assert!(active(Err(DbError::Decode("garbled".into()))));
}

#[tokio::test]
async fn a_guard_announces_when_its_task_panics() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let held = groups.clone();
    let task_bob = bob.clone();
    let panicked = tokio::spawn(async move {
        let _guard = held.guard("grp_1", vec![News::Member(task_bob)]);
        panic!("a change failing halfway");
    })
    .await;
    assert!(panicked.is_err());
    assert_eq!(changes.try_recv(), Ok(member_change(&bob)));
}

#[tokio::test]
async fn a_panicking_change_is_unknown_and_503() {
    let groups = unreachable();
    let permit = groups.begin_edit(None).unwrap();
    let answer: Result<(), GroupError> = groups
        .detached(permit, async { panic!("a change failing halfway") })
        .await;
    let err = answer.unwrap_err();
    assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
    assert_eq!(
        status_and_retry(err),
        (StatusCode::SERVICE_UNAVAILABLE, Some("1".to_owned()))
    );
    // Its permit came back with it.
    assert_eq!(groups.edits_free(), MAX_EDITS_AT_ONCE);
}

#[tokio::test]
async fn an_unknown_outcome_is_503_with_when_to_retry() {
    let groups = unreachable();
    let bob = actor("bob@providera.com");
    let err = groups.set_role("grp_1", &bob, "member").await.unwrap_err();
    assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
    assert_eq!(
        status_and_retry(err),
        (StatusCode::SERVICE_UNAVAILABLE, Some("1".to_owned()))
    );
}

/// At the limit a change is refused before it touches the database (here
/// any query fails), with `503` and when to retry; joins, under their own
/// limit, still run; one permit back, changes run again.
#[tokio::test]
async fn only_so_many_changes_run_at_once() {
    let groups = unreachable();
    let bob = actor("bob@providera.com");
    let mut held = Vec::new();
    for _ in 0..MAX_EDITS_AT_ONCE {
        held.push(groups.begin_edit(None).unwrap());
    }
    assert_eq!(groups.edits_free(), 0);
    let refused = groups.set_role("grp_1", &bob, "member").await.unwrap_err();
    assert!(matches!(refused, GroupError::Busy), "{refused:?}");
    assert_eq!(
        status_and_retry(refused),
        (StatusCode::SERVICE_UNAVAILABLE, Some("1".to_owned()))
    );
    let kicked = groups.kick(&bob, "grp_1", &bob).await;
    assert!(matches!(kicked, Err(GroupError::Busy)), "{kicked:?}");
    let joined = groups.add_member("grp_1", &bob, "member", 0).await;
    assert!(matches!(joined, Err(GroupError::Unknown(_))), "{joined:?}");
    held.pop();
    let ran = groups.set_role("grp_1", &bob, "member").await;
    assert!(matches!(ran, Err(GroupError::Unknown(_))), "{ran:?}");
    assert_eq!(groups.edits_free(), 1);
}

/// Every caller-started change counts against its caller's share
/// (docs/decisions/0026): at it, each is `429` before it touches the
/// database, while another caller's, and the provider's own, still run.
#[tokio::test]
async fn a_caller_holds_only_its_share_of_the_change_permits() {
    use crate::groups::shares::MAX_EDITS_PER_ACTOR;
    use re_ofscp_types::groups::{
        ChannelCreateRequest, ChannelUpdateRequest, GroupCreateRequest, GroupUpdateRequest,
    };
    let groups = unreachable();
    let bob = actor("bob@remote.example");
    let carol = actor("carol@providera.com");
    let _held: Vec<_> = (0..MAX_EDITS_PER_ACTOR)
        .map(|_| groups.begin_edit(Some(&bob)).unwrap())
        .collect();
    fn over<T>(r: Result<T, GroupError>) -> bool {
        matches!(r, Err(GroupError::OverShare))
    }
    use serde_json::json;
    let create: GroupCreateRequest = serde_json::from_value(json!({"name": "G"})).unwrap();
    let patch: GroupUpdateRequest = serde_json::from_value(json!({"name": "H"})).unwrap();
    let channel: ChannelCreateRequest =
        serde_json::from_value(json!({"name": "c", "type": "text"})).unwrap();
    let cpatch: ChannelUpdateRequest = serde_json::from_value(json!({"name": "d"})).unwrap();
    let g = "grp_1";
    assert!(over(groups.create_group(&bob, create, 0).await));
    assert!(over(groups.update_group(&bob, g, &patch, 0).await));
    assert!(over(groups.delete_group(&bob, g).await));
    assert!(over(groups.create_channel(&bob, g, channel, 0).await));
    assert!(over(
        groups.update_channel(&bob, g, "ch_1", &cpatch, 0).await
    ));
    assert!(over(groups.delete_channel(&bob, g, "ch_1").await));
    assert!(over(groups.leave(&bob, g).await));
    assert!(over(groups.kick(&bob, g, &carol).await));
    assert!(over(groups.change_role(&bob, g, &carol, Ok("admin")).await));
    assert!(over(groups.set_display_name(&bob, g, &bob, Ok(None)).await));
    let refused = groups.leave(&bob, g).await.unwrap_err();
    assert_eq!(
        status_and_retry(refused),
        (StatusCode::TOO_MANY_REQUESTS, Some("1".to_owned()))
    );
    // Others run (and fail at the unreachable database).
    let ran = groups.leave(&carol, g).await;
    assert!(matches!(ran, Err(GroupError::Unknown(_))), "{ran:?}");
    let ran = groups.set_role(g, &bob, "member").await;
    assert!(matches!(ran, Err(GroupError::Unknown(_))), "{ran:?}");
    let ran = groups.remove_member(g, &bob).await;
    assert!(matches!(ran, Err(GroupError::Unknown(_))), "{ran:?}");
}

#[tokio::test]
async fn a_change_whose_caller_went_away_still_runs_to_its_end() {
    // Dropped after its first poll: the change runs on in its own task,
    // holding its permit until it ends. (That it announces a write it may
    // have made is tests/groups_outcomes.rs's, over a real database: here
    // every read fails first, so there is nothing to announce.)
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let mut change = Box::pin(groups.set_role("grp_1", &bob, "member"));
    poll_once(&mut change).await;
    drop(change);
    let flushed = tokio::time::timeout(Duration::from_secs(10), groups.flush()).await;
    assert!(flushed.is_ok(), "the change never ended");
    assert_eq!(groups.edits_free(), MAX_EDITS_AT_ONCE);
    assert!(changes.try_recv().is_err(), "nothing was written");
}
