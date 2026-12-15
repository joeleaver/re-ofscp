//! Unit tests for the announcements group writes make: a write whose
//! outcome is unknown may have committed, so it is announced as if it had;
//! a change that fails before it writes anything announces nothing. Lost
//! answers of real writes are in tests/groups_outcomes.rs.

use std::sync::Arc;

use re_ofscp_types::{Actor, Authority};
use tokio::sync::broadcast::error::TryRecvError;

use super::*;
use crate::db::{Db, DbConfig};
use crate::groups::MembershipListener;
use crate::groups::admission::Admission;
use crate::groups::invite_store::StoredInvite;
use crate::groups::invites::By;
use crate::groups::join_flow::{PendingJoin, Unjoined};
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
        Arc::new(Db::new(DbConfig::new(
            "127.0.0.1:9",
            Authority::parse_canonical("providera.com").unwrap(),
        ))),
        Arc::new(SystemClock),
    )
}

#[tokio::test]
async fn a_removal_that_cannot_read_writes_and_announces_nothing() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@remote.example");
    let err = groups.remove_member("grp_1", &bob).await.unwrap_err();
    assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
}

#[tokio::test]
async fn a_role_change_that_cannot_read_writes_and_announces_nothing() {
    let groups = unreachable();
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let err = groups.set_role("grp_1", &bob, "member").await.unwrap_err();
    assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
    assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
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

/// Count what reached `changes` and `recorder`, all of it changes of
/// bob's membership of `grp_1`: how many the broadcast carried, and how
/// many the listener was told of.
fn announced(
    changes: &mut tokio::sync::broadcast::Receiver<AccessChange>,
    recorder: &Recorder,
    bob: &Actor,
) -> (usize, usize) {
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
        told.iter().all(|(g, a)| g == "grp_1" && a == bob),
        "{told:?}"
    );
    (broadcast, told.len())
}

#[tokio::test]
async fn a_failed_activation_is_announced() {
    // The activation's answer was lost: it may have committed, so its
    // guard announces it. Its take-back cannot even read the group here,
    // so it writes (and announces) nothing, and the join is `503`.
    let groups = unreachable();
    let recorder = Arc::new(Recorder::default());
    groups.on_membership(recorder.clone());
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let err = groups
        .finish_join("grp_1", &bob, join(), Admission::Unconditional, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Unjoined::Unknown(GroupError::Unknown(_))),
        "{err:?}"
    );
    assert_eq!(announced(&mut changes, &recorder, &bob), (1, 1));
}

#[tokio::test]
async fn a_failed_recount_after_activation_is_unknown() {
    // Settling a join known active, whose recount fails: it is taken
    // back, and as that take-back fails before it writes, the join's
    // outcome is unknown, with nothing more to announce (the activation
    // was announced by `finish_join`).
    let groups = unreachable();
    let recorder = Arc::new(Recorder::default());
    groups.on_membership(recorder.clone());
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    let err = groups
        .settle_join("grp_1", &bob, "join_1", &Admission::Unconditional)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Unjoined::Unknown(GroupError::Unknown(_))),
        "{err:?}"
    );
    assert_eq!(announced(&mut changes, &recorder, &bob), (0, 0));
}

#[tokio::test]
async fn a_dropped_join_still_settles_and_announces() {
    // The client goes away once the join's activation is under way: the
    // request's future is dropped unpolled. The activation (which may
    // have committed, as its failure here may have) is still run,
    // announced and settled by its own task, which a flush waits for.
    let groups = unreachable();
    let recorder = Arc::new(Recorder::default());
    groups.on_membership(recorder.clone());
    let mut changes = groups.subscribe_changes();
    let bob = actor("bob@providera.com");
    drop(groups.finish_join("grp_1", &bob, join(), Admission::Unconditional, None));
    let flushed = tokio::time::timeout(std::time::Duration::from_secs(10), groups.flush()).await;
    assert!(flushed.is_ok(), "the dropped join was never settled");
    assert_eq!(announced(&mut changes, &recorder, &bob), (1, 1));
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
    // The activation is never sent, so nothing is announced. Deleting
    // its pending row failed here: not known to have ended it, so the
    // join's slot is kept (`503`, decision 0020, "Invite slots").
    assert!(
        matches!(err, Unjoined::Unknown(GroupError::Unknown(_))),
        "{err:?}"
    );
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
        grants_guest: false,
    };
    let mut held = Vec::new();
    // Held by as many actors as it takes: each has only its share.
    for i in 0..crate::groups::MAX_JOINS_AT_ONCE {
        let joiner = actor(&format!("user{i}@providera.com"));
        held.push(groups.begin_join(Some(&joiner)).unwrap());
    }
    let joined = groups.add_member("grp_1", &bob, "member", 0).await;
    assert!(matches!(joined, Err(GroupError::Busy)), "{joined:?}");
    let redeemed = groups
        .use_invite(&invite, &bob, By::Invite)
        .await
        .map_err(GroupError::from);
    assert!(matches!(redeemed, Err(GroupError::Busy)), "{redeemed:?}");
    // One ends: the next may run, one at a time.
    held.pop();
    for _ in 0..2 {
        let joined = groups.add_member("grp_1", &bob, "member", 0).await;
        assert!(matches!(joined, Err(GroupError::Unknown(_))), "{joined:?}");
        let redeemed = groups
            .use_invite(&invite, &bob, By::Invite)
            .await
            .map_err(GroupError::from);
        assert!(
            matches!(redeemed, Err(GroupError::Unknown(_))),
            "{redeemed:?}"
        );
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

/// An open join as `who`, charged to `who`.
async fn open_join(groups: &Groups, who: &Actor) -> Result<bool, GroupError> {
    Ok(groups
        .join_member("grp_1", who, "member", 0, Admission::Open, Some(who))
        .await?)
}

/// One actor, or one remote provider's actors together, cannot hold every
/// join permit (docs/decisions/0026): past its share a join or redemption
/// is `429` before it touches the database, while others still run. The
/// provider's own change (the seam) is charged to no one.
#[tokio::test]
async fn a_joiner_holds_only_its_share_of_the_join_permits() {
    use crate::groups::shares::{MAX_JOINS_PER_ACTOR, MAX_JOINS_PER_PROVIDER};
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
        grants_guest: false,
    };
    let mut held: Vec<_> = (0..MAX_JOINS_PER_ACTOR)
        .map(|_| groups.begin_join(Some(&bob)).unwrap())
        .collect();
    let joined = open_join(&groups, &bob).await;
    assert!(matches!(joined, Err(GroupError::OverShare)), "{joined:?}");
    let seam = groups.add_member("grp_1", &bob, "member", 0).await;
    assert!(matches!(seam, Err(GroupError::Unknown(_))), "{seam:?}");
    let redeemed = groups
        .use_invite(&invite, &bob, By::Invite)
        .await
        .map_err(GroupError::from);
    assert!(
        matches!(redeemed, Err(GroupError::OverShare)),
        "{redeemed:?}"
    );
    assert_eq!(
        groups.joins_free(),
        crate::groups::MAX_JOINS_AT_ONCE - MAX_JOINS_PER_ACTOR
    );
    // Someone else's join runs (and fails at the unreachable database).
    let carol = actor("carol@providera.com");
    let joined = open_join(&groups, &carol).await;
    assert!(matches!(joined, Err(GroupError::Unknown(_))), "{joined:?}");
    // bob's provider fills its share with other actors: then none of its
    // actors may start one, though each is under its own.
    for i in MAX_JOINS_PER_ACTOR..MAX_JOINS_PER_PROVIDER {
        let minted = actor(&format!("mint{i}@remote.example"));
        held.push(groups.begin_join(Some(&minted)).unwrap());
    }
    let dave = actor("dave@remote.example");
    let joined = open_join(&groups, &dave).await;
    assert!(matches!(joined, Err(GroupError::OverShare)), "{joined:?}");
    let joined = open_join(&groups, &actor("erin@other.example")).await;
    assert!(matches!(joined, Err(GroupError::Unknown(_))), "{joined:?}");
    // One ends: the provider has room again.
    held.pop();
    let joined = open_join(&groups, &dave).await;
    assert!(matches!(joined, Err(GroupError::Unknown(_))), "{joined:?}");
    let refusal = axum::response::IntoResponse::into_response(crate::problem::Problem::from(
        GroupError::OverShare,
    ));
    assert_eq!(refusal.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusal.headers()["retry-after"], "1");
}
