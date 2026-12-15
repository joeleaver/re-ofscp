//! Known failures by name (design section 13, "Tests" 4): the six
//! failures the transfer protocol's history records (F1 to F6) and a
//! delete of a group by one who no longer owns it (F-D), each pinned to the
//! one interleaving that produced it, with the property it broke asserted
//! and the answers the design gives. The model's mutants have theirs in
//! tests/protocol_known_mutants.rs.
//!
//! Each test holds an operation before a named statement
//! (`common/known.rs`), runs others whole meanwhile, lets it go, and then
//! judges the state left as the generated suites do
//! (`common/protocol_judge.rs`: I1 to I10 as the stored state and answers
//! show them, then I8).

mod common;

use common::known::{
    any_write, begin, commit, deleting, fence, former_owner_write, group_read, row_read,
};
use common::known_run::{Held, Run};
use common::protocol::{Answer, Op, Start, Who, answer};
use common::protocol_judge::Snapshot;
use common::proxy::{Loss, Proxy};
use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;
use re_ofscp_server::groups::ops::GroupError;
use re_ofscp_types::groups::GroupUpdateRequest;
use serde_json::json;
use std::sync::Arc;

use Answer::{Ok as Done, Refused, Unknown};
use Op::{D, K, Nk, Sweep, T};
use Who::{A, B, C};

async fn snapshot(run: &Run) -> Snapshot {
    let store = &run.world.env.state.groups.store;
    Snapshot::read(store, &run.scene).await.unwrap()
}

/// F1 (history item 1): a former owner removed by the new owner stays
/// out, whatever write of their row an earlier attempt at the same
/// transfer still had to send (I5, I6).
#[tokio::test]
async fn a_removed_former_owner_stays_out_whatever_lands_late() {
    let mut run = Run::new(Start::Fresh).await;
    let late = former_owner_write(run.key(A));
    let first = run.hold(T(A, B), "its write of A's row", late).await;
    run.whole(T(A, B)).await;
    run.whole(K(B, A)).await;
    run.release(first).await;
    run.answered(&[(T(A, B), Done), (K(B, A), Done), (T(A, B), Refused(403))]);
    let s = snapshot(&run).await;
    assert!(!s.belongs(A), "A was removed and belongs again [{s}]");
    run.judged().await;
}

/// F2 (history item 2): no one removed while a transfer to them was
/// prepared ever owns the group (I2): the removal fences the group, so the
/// transfer's commit misses and, judged again, finds no member to hand it
/// to.
#[tokio::test]
async fn a_member_removed_during_a_transfer_to_them_never_owns_the_group() {
    let mut run = Run::new(Start::Fresh).await;
    let first = former_owner_write(run.key(A));
    let first = run.hold(T(A, B), "its write of A's row", first).await;
    run.whole(T(A, B)).await;
    let back = run.hold(T(B, A), "its commit", commit()).await;
    run.release(first).await;
    run.whole(K(B, A)).await;
    run.release(back).await;
    run.answered(&[
        (T(A, B), Done),
        (T(A, B), Refused(403)),
        (K(B, A), Done),
        (T(B, A), Refused(404)),
    ]);
    let s = snapshot(&run).await;
    assert_eq!(s.group.map(|g| g.0), Some(B), "[{s}]");
    assert!(!s.belongs(A), "A was removed and belongs [{s}]");
    run.judged().await;
}

/// `editor`s moderate; only `admin`s hold everything.
fn editors_moderate() -> GroupUpdateRequest {
    let body = json!({
        "roles": [{"name": "editor"}],
        "permissions": {
            "manage": ["admin"],
            "moderate": ["admin", "editor"],
            "post": ["admin", "editor", "member"],
        },
    });
    serde_json::from_value(body).unwrap()
}

/// F3 (history item 3): a removal judged against a member's row never
/// ends the row a transfer there and back left in its place, which holds a
/// role the remover may not act on (I5): the write misses, and judged
/// again the removal is refused.
#[tokio::test]
async fn a_removal_never_ends_a_role_it_was_not_judged_against() {
    let mut run = Run::new(Start::Fresh).await;
    let (env, gid) = (&run.world.env, run.scene.gid.clone());
    let (a, c) = (run.scene.actor(A).clone(), run.scene.actor(C).clone());
    let now = common::harness::SIGNED_AT.unix_timestamp();
    let groups = &env.state.groups;
    groups
        .update_group(&a, &gid, &editors_moderate(), now)
        .await
        .unwrap();
    assert!(groups.add_member(&gid, &c, "editor", now).await.unwrap());
    let removal = common::known::removal_of(run.key(B));
    let kick = run.hold(K(C, B), "its write of B's row", removal).await;
    run.whole(T(A, B)).await;
    run.whole(T(B, A)).await;
    run.release(kick).await;
    run.answered(&[(T(A, B), Done), (T(B, A), Done), (K(C, B), Refused(403))]);
    let s = snapshot(&run).await;
    let b = s.row(B).expect("B has a row");
    assert!(
        b.active && b.role == "admin",
        "B's admin row was ended [{s}]"
    );
    // C's `editor` role is the test's own setup, which the judge, knowing
    // only the suites' roles, would take for one nothing gave: I8 alone.
    let turn = run.world.turn([]).await;
    common::protocol_judge::unstuck(&run.world, &run.scene, turn)
        .await
        .unwrap();
}

/// F4 (history item 4): a transfer resumed after the group went to B and
/// back still leaves its former owner an active row (I3, I4): the row it
/// read first has a new version by then, so it is read and written again.
#[tokio::test]
async fn a_former_owner_keeps_a_membership_when_a_transfer_resumes_late() {
    let mut run = Run::new(Start::Handed).await;
    let own = row_read(run.key(A));
    let mut late = run.hold(T(A, B), "its read of A's row", own).await;
    let gid = run.scene.gid.clone();
    late.stepped
        .to("its read of the group", group_read(gid))
        .await;
    run.whole(T(A, B)).await;
    run.whole(T(B, A)).await;
    run.release(late).await;
    run.answered(&[(T(A, B), Done), (T(B, A), Done), (T(A, B), Done)]);
    let s = snapshot(&run).await;
    assert_eq!(s.group.map(|g| g.0), Some(B), "[{s}]");
    let a = s.row(A).expect("A, the former owner, has no row");
    assert!(a.active && a.role == "admin", "[{s}]");
    run.judged().await;
}

/// F5 (history item 5): a removal of the target cut off before its fence
/// has changed nothing, so the transfer that commits then hands the group
/// to a member whose row is intact, which the sweeper leaves alone (I2,
/// I4).
#[tokio::test]
async fn a_target_whose_removal_was_cut_short_owns_with_its_membership() {
    let mut run = Run::new(Start::Fresh).await;
    let transfer = run.hold(T(A, B), "its commit", commit()).await;
    let kick = run.hold(K(A, B), "its fence", fence()).await;
    run.cut(kick).await;
    run.whole(Sweep).await;
    run.release(transfer).await;
    run.answered(&[(K(A, B), Unknown), (Sweep, Done), (T(A, B), Done)]);
    let s = snapshot(&run).await;
    assert_eq!(s.group.map(|g| g.0), Some(B), "[{s}]");
    assert!(
        s.row(B).is_some_and(|r| r.active),
        "B owns without a row [{s}]"
    );
    run.judged().await;
}

/// F6 (history item 6): the nickname the target sets while a transfer to
/// them commits is the group's owner nickname afterwards, and the sweeper
/// takes nothing of it (I9): the commit carries the row's nickname, and a
/// nickname that loses the race to it goes to the group's.
#[tokio::test]
async fn the_new_owners_nickname_survives_the_commit_and_the_sweeper() {
    let mut run = Run::new(Start::Fresh).await;
    let transfer = run.hold(T(A, B), "its commit", commit()).await;
    let (scene, b) = (run.scene.clone(), run.scene.actor(B).clone());
    let gid = scene.gid.clone();
    let named = begin(&run.world.env, "Nk(B)", move |g: Arc<Groups>| async move {
        answer(g.set_display_name(&b, &gid, &b, Ok(Some("Ollie"))).await)
    })
    .await;
    let mut named = Held {
        op: Nk(B),
        began: run.log.tick(),
        stepped: named,
    };
    named.stepped.to("its first write", any_write()).await;
    run.release(transfer).await;
    run.release(named).await;
    run.whole(Sweep).await;
    run.answered(&[(T(A, B), Done), (Nk(B), Done), (Sweep, Done)]);
    let g = run.group().await.expect("the group");
    assert_eq!(g.owner, *scene.actor(B));
    assert_eq!(g.owner_display_name.as_deref(), Some("Ollie"));
    run.judged().await;
}

/// F-D: a delete begun by the owner never ends the group once they have
/// handed it on (its D2 is guarded on the owner): `403`, and the group
/// lives.
#[tokio::test]
async fn a_delete_never_ends_a_group_its_caller_handed_on() {
    let mut run = Run::new(Start::Fresh).await;
    let delete = run.hold(D(A), "its D2", deleting()).await;
    run.whole(T(A, B)).await;
    run.release(delete).await;
    run.answered(&[(T(A, B), Done), (D(A), Refused(403))]);
    let g = run.group().await.expect("the group was deleted");
    assert_eq!(g.owner, *run.scene.actor(B));
    run.judged().await;
}

/// F-D: a delete whose D2 missed because the group went away and back
/// judges again and deletes it as its owner.
#[tokio::test]
async fn a_delete_overtaken_by_a_round_trip_deletes_as_the_owner() {
    let mut run = Run::new(Start::Fresh).await;
    let delete = run.hold(D(A), "its D2", deleting()).await;
    run.whole(T(A, B)).await;
    run.whole(T(B, A)).await;
    run.release(delete).await;
    run.answered(&[(T(A, B), Done), (T(B, A), Done), (D(A), Done)]);
    assert!(run.group().await.is_none(), "the group lives");
    run.judged().await;
}

/// F-D: a D2 whose answer is lost is `503`, and when it reaches the
/// database after the group was handed on it ends nothing.
#[tokio::test]
async fn a_late_delete_ends_nothing_once_the_group_was_handed_on() {
    let mut run = Run::new(Start::Fresh).await;
    let proxy = Proxy::new(&run.world.env.state.config.rhypedb_addr).await;
    proxy.lose("status: \"deleting\"", Loss::Late);
    let groups = Arc::new(Groups::new(
        run.world.env.state.config.domain.clone(),
        Arc::new(Db::new(DbConfig::new(
            proxy.addr(),
            run.world.env.state.config.domain.clone(),
        ))),
        run.world.env.clock.clone(),
    ));
    let began = run.log.tick();
    let gone = groups
        .delete_group(run.scene.actor(A), &run.scene.gid)
        .await;
    assert!(matches!(gone, Err(GroupError::Unknown(_))), "{gone:?}");
    groups.flush().await;
    let how = common::protocol::How::Whole;
    run.log.ended(D(A), how, began, Unknown);
    run.whole(T(A, B)).await;
    proxy.deliver_late().await;
    run.answered(&[(D(A), Unknown), (T(A, B), Done)]);
    let g = run.group().await.expect("the group was deleted");
    assert_eq!(g.owner, *run.scene.actor(B));
    run.judged().await;
}

/// F-D: D2 is the delete's whole effect: cut off after it, the delete has
/// succeeded, and the sweeper finishes it.
#[tokio::test]
async fn a_delete_cut_off_after_it_began_is_finished_by_the_sweeper() {
    let mut run = Run::new(Start::Fresh).await;
    let mut delete = run.hold(D(A), "its D2", deleting()).await;
    let past = any_statement();
    delete.stepped.to("the statement after its D2", past).await;
    run.cut(delete).await;
    run.whole(Sweep).await;
    run.answered(&[(D(A), Done), (Sweep, Done)]);
    assert!(run.group().await.is_none(), "the sweeper left the group");
    run.judged().await;
}

fn any_statement() -> common::known::At {
    Box::new(|_| true)
}

/// F-D: deletes begun by the owner before and after a transfer end the
/// group once, by the owner: the first is `403`.
#[tokio::test]
async fn of_two_deletes_only_the_owners_ends_the_group() {
    let mut run = Run::new(Start::Fresh).await;
    let first = run.hold(D(A), "its D2", deleting()).await;
    run.whole(T(A, B)).await;
    let second = run.hold(D(B), "its D2", deleting()).await;
    run.release(first).await;
    run.release(second).await;
    run.answered(&[(T(A, B), Done), (D(A), Refused(403)), (D(B), Done)]);
    assert!(run.group().await.is_none(), "the group lives");
    run.judged().await;
}
