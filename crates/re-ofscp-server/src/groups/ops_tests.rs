//! Unit tests for the announcements group writes make: a write that fails
//! may have committed, so it is announced as if it had.

use std::sync::Arc;

use re_ofscp_types::{Actor, Authority};
use tokio::sync::broadcast::error::TryRecvError;

use super::*;
use crate::db::{Db, DbConfig};
use crate::groups::MembershipListener;
use crate::groups::admission::Admission;
use crate::groups::invite_store::StoredInvite;
use crate::groups::member_ops::{PendingJoin, Unjoined};
use crate::signing::SystemClock;

fn actor(s: &str) -> Actor {
    Actor::parse_canonical(s).unwrap()
}

/// Groups over a database nothing listens on: every query fails, as a
/// write whose reply was lost after the commit would.
fn unreachable() -> Groups {
    Groups::new(
        Authority::parse_canonical("providera.com").unwrap(),
        // Port 9 (discard): refused at once.
        Arc::new(Db::new(DbConfig::new("127.0.0.1:9"))),
        Arc::new(SystemClock),
    )
}

#[test]
fn only_a_write_known_to_change_nothing_goes_unannounced() {
    let announced = |written: Result<bool, ()>| {
        let mut announced = false;
        announce_unless(&written, |set| !set, || announced = true);
        announced
    };
    assert!(announced(Ok(true)));
    assert!(!announced(Ok(false)));
    assert!(announced(Err(())));
}

#[tokio::test]
async fn a_failed_membership_removal_is_announced() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@remote.example");
    let err = groups.remove_member("grp_1", &bob).await.unwrap_err();
    assert!(matches!(err, GroupError::Db(_)), "{err:?}");
    assert_eq!(
        changes.try_recv(),
        Ok(AccessChange::Member {
            group_id: "grp_1".into(),
            actor: bob,
        })
    );
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

#[tokio::test]
async fn a_failed_role_change_is_announced() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let err = groups.set_role("grp_1", &bob, "member").await.unwrap_err();
    assert!(matches!(err, GroupError::Db(_)), "{err:?}");
    assert_eq!(
        changes.try_recv(),
        Ok(AccessChange::Member {
            group_id: "grp_1".into(),
            actor: bob,
        })
    );
}

/// A membership listener that records every change it is told of.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<(String, Actor)>>);

impl MembershipListener for Recorder {
    fn membership_changed(&self, group_id: &str, actor: &Actor) {
        self.0
            .lock()
            .unwrap()
            .push((group_id.to_owned(), actor.clone()));
    }
}

fn join() -> PendingJoin {
    PendingJoin::begin().unwrap()
}

/// Settle a join whose activation answered `activated`, over a database
/// that fails every query (so the recount and the take-back fail too):
/// the failure, then how many member changes the broadcast carried and the
/// listener was told of.
async fn settle(activated: Result<(), GroupError>) -> (Unjoined, usize, usize) {
    let groups = unreachable();
    let recorder = Arc::new(Recorder::default());
    groups.on_membership(recorder.clone());
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let err = groups
        .settle_join(
            "grp_1",
            &bob,
            "join_1",
            &Admission::Unconditional,
            activated,
        )
        .await
        .unwrap_err();
    let want = AccessChange::Member {
        group_id: "grp_1".into(),
        actor: bob.clone(),
    };
    let mut broadcast = 0;
    while let Ok(change) = changes.try_recv() {
        assert_eq!(change, want);
        broadcast += 1;
    }
    let told = recorder.0.lock().unwrap().clone();
    assert!(
        told.iter().all(|(g, a)| g == "grp_1" && *a == bob),
        "{told:?}"
    );
    (err, broadcast, told.len())
}

#[tokio::test]
async fn a_failed_activation_is_announced_and_taken_back() {
    // The activation's write may have committed although it failed.
    let lost = GroupError::Db(DbError::Contended("reply lost".into()));
    let (err, broadcast, told) = settle(Err(lost)).await;
    assert!(
        matches!(err, Unjoined::Unknown(GroupError::Db(_))),
        "{err:?}"
    );
    // Once for the join, once for the take-back (whose write failed too).
    assert_eq!((broadcast, told), (2, 2));
}

#[tokio::test]
async fn a_dropped_join_still_settles_and_announces() {
    // The client goes away once the join's activation is under way: the
    // request's future is dropped unpolled. The activation (which may
    // have committed, as its failure here may have) is still settled,
    // announced and taken back, by its own task.
    let groups = unreachable();
    let recorder = Arc::new(Recorder::default());
    groups.on_membership(recorder.clone());
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    drop(groups.finish_join("grp_1", &bob, join(), Admission::Unconditional, None));
    let settled = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while recorder.0.lock().unwrap().len() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(settled.is_ok(), "the dropped join was never settled");
    let want = AccessChange::Member {
        group_id: "grp_1".into(),
        actor: bob.clone(),
    };
    // Once for the join, once for the take-back.
    assert_eq!(changes.try_recv(), Ok(want.clone()));
    assert_eq!(changes.try_recv(), Ok(want));
    let told = recorder.0.lock().unwrap().clone();
    assert_eq!(told, vec![("grp_1".to_owned(), bob.clone()); 2]);
}

#[tokio::test]
async fn an_awaited_join_answers_its_settled_result() {
    let groups = unreachable();
    let bob = actor("bob@providera.com");
    let err = groups
        .finish_join("grp_1", &bob, join(), Admission::Unconditional, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Unjoined::Unknown(GroupError::Db(_))),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_failed_recount_after_activation_is_announced_and_taken_back() {
    let (err, broadcast, told) = settle(Ok(())).await;
    assert!(
        matches!(err, Unjoined::Unknown(GroupError::Db(_))),
        "{err:?}"
    );
    assert_eq!((broadcast, told), (2, 2));
}

#[tokio::test]
async fn a_join_too_slow_to_activate_is_never_activated() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let slow = std::time::Duration::from_secs(1);
    let join = PendingJoin {
        started: join().started.checked_sub(ACTIVATE_WITHIN + slow).unwrap(),
        ..join()
    };
    let bob = actor("bob@providera.com");
    let err = groups
        .finish_join("grp_1", &bob, join, Admission::Unconditional, None)
        .await
        .unwrap_err();
    // Its take-back failed here, but an activation that was never tried
    // admitted no one and has nothing to announce.
    assert!(matches!(err, Unjoined::Out(GroupError::Db(_))), "{err:?}");
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

/// At the limit a join and a redemption are refused before they touch the
/// database (here any query fails), with `503` and when to retry; under it
/// they run.
#[tokio::test]
async fn only_so_many_joins_run_at_once() {
    let groups = unreachable();
    let bob = actor("bob@remote.example");
    let invite = StoredInvite {
        id: "inv_1".into(),
        group_id: "grp_1".into(),
        channel_id: None,
        role: "member".into(),
        max_uses: Some(1),
        counter: 0,
        expires_at: None,
        created_by: actor("alice@providera.com"),
        created_at: 0,
    };
    let mut held = Vec::new();
    for _ in 0..crate::groups::MAX_JOINS_AT_ONCE {
        held.push(groups.begin_join().unwrap());
    }
    let joined = groups.add_member("grp_1", &bob, "member", 0).await;
    assert!(matches!(joined, Err(GroupError::Busy)), "{joined:?}");
    let redeemed = groups.use_invite(&invite, &bob).await;
    assert!(matches!(redeemed, Err(GroupError::Busy)), "{redeemed:?}");
    // One ends: the next may run, one at a time.
    held.pop();
    for _ in 0..2 {
        let joined = groups.add_member("grp_1", &bob, "member", 0).await;
        assert!(matches!(joined, Err(GroupError::Db(_))), "{joined:?}");
        let redeemed = groups.use_invite(&invite, &bob).await;
        assert!(matches!(redeemed, Err(GroupError::Db(_))), "{redeemed:?}");
    }
    let refusal = axum::response::IntoResponse::into_response(crate::problem::Problem::from(
        GroupError::Busy,
    ));
    assert_eq!(
        refusal.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(refusal.headers()["retry-after"], "1");
}
