//! Known failures by name, the model's (design section 13, "Tests" 4):
//! for each mutant of the model (`model/new.rs`, `MUTANTS`) that one
//! stall with any sequence in its gap does not find, the interleaving that
//! does, with the property it breaks asserted and the answers the design
//! gives. The history's own failures are in tests/protocol_known.rs.

mod common;

use std::sync::Arc;

use common::gated::Gated;
use common::invites::{redeem, rows_of_group};
use common::joins::{GROUP_READ, done, held_at_the_final_check, patch};
use common::known::{
    activation, begin_through, commit, fence, group_read, removal_of, row_read, stamp_of,
};
use common::known_run::{Held, Run};
use common::legacy;
use common::members::set_role;
use common::protocol::{Answer, How, Op, Start, Who, answer, sweep_at};
use common::protocol_judge::Snapshot;
use common::proxy::{Loss, Proxy};
use re_ofscp_server::db::{Db, DbConfig, Ql};
use re_ofscp_server::groups::Groups;
use re_ofscp_server::groups::ops::GroupError;
use serde_json::json;

use Answer::{Ok as Done, Refused, Unknown};
use Op::{E, J, K, Sweep, T};
use Who::{A, B, C};

async fn snapshot(run: &Run) -> Snapshot {
    let store = &run.world.env.state.groups.store;
    Snapshot::read(store, &run.scene).await.unwrap()
}

/// A provider of the run's database whose link is `proxy`.
fn over(run: &Run, proxy: &Proxy) -> Arc<Groups> {
    Arc::new(Groups::new(
        run.world.env.state.config.domain.clone(),
        Arc::new(Db::new(DbConfig::new(proxy.addr()))),
        run.world.env.clock.clone(),
    ))
}

/// A proxy of the run's database.
async fn proxy(run: &Run) -> Proxy {
    Proxy::new(&run.world.env.state.config.rhypedb_addr).await
}

/// The text of the fence of the run's group as it now stands.
async fn fence_text(run: &Run) -> String {
    let g = run.group().await.expect("the group");
    format!(".update({{ revision: {} }})", g.revision + 1)
}

/// `op` run whole over `groups`, logged.
async fn whole_over(run: &mut Run, groups: &Arc<Groups>, op: Op) -> Answer {
    let began = run.log.tick();
    let scene = run.scene.clone();
    let answer = common::protocol::perform(groups.clone(), scene, op).await;
    groups.flush().await;
    run.log.ended(op, How::Whole, began, answer.clone());
    answer
}

fn assert_owner_with_row(s: &Snapshot, w: Who) {
    assert_eq!(s.group.map(|g| g.0), Some(w), "[{s}]");
    let row = s.row(w);
    assert!(
        row.is_some_and(|r| r.active),
        "{w:?} owns without its row [{s}]"
    );
}

/// Mutant 3: a transfer writes its former owner's row whole even when the
/// version it read already read right, so the former owner takes the
/// former owner's role whatever happened to that row since (I3).
#[tokio::test]
async fn a_former_owner_takes_the_admin_role_whatever_their_row_said() {
    let mut run = Run::new(Start::Fresh).await;
    run.whole(J(C)).await;
    run.whole(E(A, C)).await;
    run.whole(T(A, C)).await;
    let own = row_read(run.key(C));
    let mut late = run.hold(T(C, A), "its read of C's row", own).await;
    let gid = run.scene.gid.clone();
    late.stepped
        .to("its read of the group", group_read(gid))
        .await;
    run.whole(T(C, A)).await;
    // An edit of C's role back to `member`, logged as the edit it is.
    let (gid, a, c) = (
        run.scene.gid.clone(),
        run.scene.actor(A).clone(),
        run.scene.actor(C).clone(),
    );
    let groups = run.world.groups();
    let began = run.log.tick();
    let demoted = answer(groups.change_role(&a, &gid, &c, Ok("member")).await);
    run.log.ended(E(A, C), How::Whole, began, demoted);
    run.whole(T(A, C)).await;
    run.release(late).await;
    run.answered(&[
        (J(C), Done),
        (E(A, C), Done),
        (T(A, C), Done),
        (T(C, A), Done),
        (E(A, C), Done),
        (T(A, C), Done),
        (T(C, A), Done),
    ]);
    let s = snapshot(&run).await;
    assert_eq!(s.group.map(|g| g.0), Some(A), "[{s}]");
    let row = s.row(C).expect("C, the former owner, has a row");
    assert!(row.active && row.role == "admin", "[{s}]");
    run.judged().await;
}

/// Mutants 10 and 35: a join's take-back judges the row by the join's own
/// id at every read. Once a transfer there and back has rewritten it as a
/// former owner's, it is not the join's to end (35), and a take-back that
/// ends nothing does not give the slot back (10): `503`, the member stays
/// one, the use stays spent.
#[tokio::test]
async fn a_take_back_after_a_round_trip_keeps_the_member_and_the_slot() {
    let env = common::groups::env_with_remotes(&[]).await;
    let olive = common::groups::local(&env, "olive").await;
    let (bob, carol) = (
        common::groups::local(&env, "bob").await,
        common::groups::local(&env, "carol").await,
    );
    let (g, t, mut gated, read, redeeming) = held_at_the_final_check(&env, &olive, &bob).await;
    patch(&env, &olive, &g, json!({"roles": []})).await;
    gated.hold(Some(GROUP_READ));
    drop(read);
    let w1: common::gated::Held = gated.held().await;
    assert!(w1.text().contains(&g), "held a read of another group");
    let (s, b) = set_role(&env, &olive, &g, "bob", "owner").await;
    assert_eq!(s, axum::http::StatusCode::OK, "{b}");
    let (s, b) = set_role(&env, &bob, &g, "olive", "owner").await;
    assert_eq!(s, axum::http::StatusCode::OK, "{b}");
    release(&gated, w1);
    let err = done(redeeming).await.unwrap_err();
    assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
    let store = &env.state.groups.store;
    let row = store.member(&g, &bob.id()).await.unwrap();
    assert!(row.is_some(), "bob, a member, was taken back");
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 1);
    let (s, b) = redeem(&env, Some(&carol), &t).await;
    assert_eq!(s, axum::http::StatusCode::CONFLICT, "{b}");
}

fn release(gated: &Gated, held: common::gated::Held) {
    gated.hold(None);
    drop(held);
}

/// Mutant 15: a fence is guarded on the revision it read, so one that a
/// commit overtook moves nothing, and the removal, judged again, finds the
/// target owns the group: `403`, and the owner keeps their row (I2, I4).
#[tokio::test]
async fn a_fence_overtaken_by_the_commit_removes_no_owner() {
    let mut run = Run::new(Start::Fresh).await;
    let transfer = run.hold(T(A, B), "its commit", commit()).await;
    let kick = run.hold(K(A, B), "its fence", fence()).await;
    run.release(transfer).await;
    run.release(kick).await;
    run.answered(&[(T(A, B), Done), (K(A, B), Refused(403))]);
    assert_owner_with_row(&snapshot(&run).await, B);
    run.judged().await;
}

/// Mutant 15, as the code has it (the fence alone losing its revision
/// guard): a fence never moves the group's revision back. One whose read
/// the owner's renames overtook misses, and the removal fences the group
/// it reads afresh, so the revision ends past every one before it (I9).
#[tokio::test]
async fn a_fence_never_moves_the_revision_back() {
    let mut run = Run::new(Start::Fresh).await;
    let transfer = run.hold(T(A, B), "its commit", commit()).await;
    let kick = run.hold(K(A, B), "its fence", fence()).await;
    run.whole(Op::Nk(A)).await;
    run.whole(Op::Nk(A)).await;
    let renamed = run.group().await.expect("the group").revision;
    run.release(kick).await;
    run.release(transfer).await;
    run.answered(&[
        (Op::Nk(A), Done),
        (Op::Nk(A), Done),
        (K(A, B), Done),
        (T(A, B), Refused(404)),
    ]);
    let after = run.group().await.expect("the group").revision;
    assert!(
        after > renamed,
        "revision {after}, after the renames {renamed}"
    );
    run.judged().await;
}

/// Mutants 36 and 15: a fence whose answer is lost is proven by the group
/// read once more only if it is past the revision guarded on *and* not
/// owned by the target: a commit to the target that moved it proves
/// nothing (36), and the fence landing after the commit moves nothing
/// (15). `403`, and the owner keeps their row.
#[tokio::test]
async fn a_lost_fence_is_not_proven_by_a_commit_to_the_target() {
    let mut run = Run::new(Start::Fresh).await;
    let lossy = proxy(&run).await;
    let transfer = run.hold(T(A, B), "its commit", commit()).await;
    let lost = fence_text(&run).await;
    let scene = run.scene.clone();
    let env = &run.world.env;
    let k = begin_through(env, lossy.addr(), "K(A,B)", move |g| {
        common::protocol::perform(g, scene, K(A, B))
    })
    .await;
    let mut kick = Held {
        op: K(A, B),
        began: run.log.tick(),
        stepped: k,
    };
    kick.stepped.to("its fence", fence()).await;
    lossy.lose(&lost, Loss::Late);
    let gid = run.scene.gid.clone();
    kick.stepped.to("its proof", group_read(gid)).await;
    run.release(transfer).await;
    lossy.deliver_late().await;
    run.release(kick).await;
    run.answered(&[(T(A, B), Done), (K(A, B), Refused(403))]);
    assert_owner_with_row(&snapshot(&run).await, B);
    run.judged().await;
}

/// Mutants 23 and 39: a fence whose answer is lost is never taken for
/// done (23), nor proven by a revision it has not moved past (39): the
/// removal answers `503` without writing, whether the fence never lands
/// or lands last, and the transfer commits to a member with their row.
#[tokio::test]
async fn a_lost_fence_proves_nothing_by_itself() {
    for loss in [Loss::Request, Loss::Late] {
        let mut run = Run::new(Start::Fresh).await;
        let lossy = proxy(&run).await;
        let transfer = run.hold(T(A, B), "its commit", commit()).await;
        lossy.lose(&fence_text(&run).await, loss);
        let groups = over(&run, &lossy);
        whole_over(&mut run, &groups, K(A, B)).await;
        run.release(transfer).await;
        lossy.deliver_late().await;
        run.answered(&[(K(A, B), Unknown), (T(A, B), Done)]);
        assert_owner_with_row(&snapshot(&run).await, B);
        run.judged().await;
    }
}

/// Mutant 16: a join activates only the row it wrote (J4 is guarded on
/// its join id): one whose row the sweeper took meanwhile is `409`, and
/// the later join of the same actor, whose row it is, succeeds.
#[tokio::test]
async fn a_join_activates_only_its_own_row() {
    let mut run = Run::new(Start::Fresh).await;
    let first = run.hold(J(C), "its activation", activation()).await;
    run.whole(Sweep).await;
    let second = run.hold(J(C), "its activation", activation()).await;
    run.release(first).await;
    run.release(second).await;
    run.answered(&[(Sweep, Done), (J(C), Refused(409)), (J(C), Done)]);
    let s = snapshot(&run).await;
    assert!(s.belongs(C), "[{s}]");
    run.judged().await;
}

/// Mutant 20: a stamp whose answer is lost is proven by its value or is
/// `503`, never sent again: sent again, it would restore a version a
/// transfer had replaced since, and a removal judged against that version
/// would then end the new owner's row (I4).
#[tokio::test]
async fn a_lost_stamp_is_never_sent_again() {
    let mut run = Run::new(Start::Fresh).await;
    let key = run.key(B);
    let unversioned = Ql::new("Membership.filter(.key == ")
        .str(&key)
        .raw(").update({ transfer_id: null })");
    run.world.env.state.db.execute(&unversioned).await.unwrap();
    let mut first = run.hold(K(A, B), "its stamp", stamp_of(key.clone())).await;
    first.stepped.lose_answer().await;
    let second = run.hold(K(A, B), "its write", removal_of(key)).await;
    run.whole(T(A, B)).await;
    run.release(first).await;
    run.release(second).await;
    run.answered(&[(T(A, B), Done), (K(A, B), Unknown), (K(A, B), Refused(403))]);
    assert_owner_with_row(&snapshot(&run).await, B);
    run.judged().await;
}

/// Mutant 19: settling the old release's unfinished transfer, which
/// changes the owner's nickname, moves the revision (I9), whatever the
/// operation that settles it then does.
#[tokio::test]
async fn settling_an_old_transfer_moves_the_revision() {
    let mut run = Run::new(Start::Unsettled).await;
    let (env, gid) = (&run.world.env, run.scene.gid.clone());
    legacy::set_nickname(env, &gid, run.scene.actor(B), Some("Bee")).await;
    let before = run.group().await.expect("the group");
    assert!(before.transfer.is_some(), "no unfinished transfer");
    run.whole(K(B, C)).await;
    run.answered(&[(K(B, C), Refused(404))]);
    let after = run.group().await.expect("the group");
    assert!(after.transfer.is_none(), "not settled");
    assert_eq!(after.owner_display_name.as_deref(), Some("Bee"));
    assert_eq!(after.revision, before.revision + 1, "I9");
    run.judged().await;
}

/// Mutant 22: a removal's write whose outcome is unknown, its row found
/// unchanged, is `503` and never sent again: sent once, it never reached
/// the database, and the member stays one.
#[tokio::test]
async fn a_lost_removal_is_never_sent_again() {
    let mut run = Run::new(Start::Fresh).await;
    let lossy = proxy(&run).await;
    let leaving = ", status: \"leaving\"";
    lossy.lose(leaving, Loss::Request);
    let before = snapshot(&run).await;
    let groups = over(&run, &lossy);
    whole_over(&mut run, &groups, K(A, B)).await;
    run.answered(&[(K(A, B), Unknown)]);
    assert_eq!(lossy.copies(leaving), 0, "the write was sent again");
    let s = snapshot(&run).await;
    let (was, is) = (before.row(B).unwrap(), s.row(B).expect("B's row"));
    assert!(is.active && is.version == was.version, "[{s}]");
    run.judged().await;
}

/// Mutant 26: a row the old release marked (`xfr_…`) counts as marked, so
/// removing that member fences the group first, and a commit of the old
/// release's that was guarded on the revision before lands nowhere (I2).
#[tokio::test]
async fn an_old_release_mark_makes_a_removal_fence_the_group() {
    let mut run = Run::new(Start::Old).await;
    let store = &run.world.env.state.groups.store;
    let read = store.group(&run.scene.gid).await.unwrap().unwrap();
    let b = run.scene.actor(B).clone();
    let row = store.member_row(&run.scene.gid, &b).await.unwrap().unwrap();
    let mark = row.version.clone().expect("the old release's mark");
    assert!(mark.starts_with("xfr_"), "{mark}");
    let joined = re_ofscp_server::timefmt::unix(&row.joined_at).unwrap();
    run.whole(K(A, B)).await;
    let now = sweep_at();
    let landed = legacy::commit(&run.world.env, &read, &b, joined, &mark, now).await;
    assert!(
        landed.is_none(),
        "the old release's commit made {b} the owner"
    );
    run.answered(&[(K(A, B), Done)]);
    let s = snapshot(&run).await;
    assert_eq!(s.group.map(|g| g.0), Some(A), "[{s}]");
    assert!(!s.belongs(B), "[{s}]");
    run.judged().await;
}
