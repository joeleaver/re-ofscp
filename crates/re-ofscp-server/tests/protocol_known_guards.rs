//! Known failures by name, the guards' (design sections 5 and 6): for each
//! mutant of a statement's guard, or of the order of an operation's reads,
//! that the generated suites and tests/protocol_known_mutants.rs leave
//! alive, the interleaving that shows the property the guard keeps. The
//! mutants are the mutation sweep's (`G…` guards, numbered ones the
//! model's); the answers asserted are the design's.

mod common;

use common::known::{At, activation, commit, deleting, fence, group_read, row_read, write_of};
use common::known_run::Run;
use common::legacy;
use common::lost::{Kind, is_write};
use common::protocol::{Answer, Op, Start, Who};
use common::proxy::Loss;

use Answer::{Ok as Done, Refused, Unknown};
use Op::{D, E, J, K, Nk, T};
use Who::{A, B, C};

/// W5, J1's or T3b's delete of a dead (`leaving`) row.
fn dead_row_delete() -> At {
    write_of(Kind::DeleteLeaving)
}

/// Any query: the next one an operation sends.
fn next() -> At {
    Box::new(|_| true)
}

/// The version a row write of `text` sets.
fn version_set_by(text: &str) -> String {
    let set = text.split(".update({ transfer_id: \"").nth(1);
    let set = set.and_then(|v| v.split('"').next());
    set.expect("a row write setting a version").to_owned()
}

/// Mutant 13: a removal's W5 deletes only a row still `leaving`. A join of
/// the removed member that cleared that row and made them a member again
/// meanwhile keeps its membership (I6 allows it; nothing ends it).
#[tokio::test]
async fn a_removal_deletes_only_the_dead_row_it_left() {
    let mut run = Run::new(Start::Fresh).await;
    let kick = run
        .hold(K(A, B), "its delete of the dead row", dead_row_delete())
        .await;
    run.whole(J(B)).await;
    run.release(kick).await;
    run.answered(&[(J(B), Done), (K(A, B), Done)]);
    let s = run.snapshot().await;
    assert!(s.belongs(B), "the join's membership was deleted [{s}]");
    run.judged().await;
}

/// Mutant 18: a join's J1 deletes its actor's row only while it is dead.
/// One whose actor became a member meanwhile (by another join) ends no
/// membership, wherever it then stops.
#[tokio::test]
async fn a_join_deletes_only_a_dead_row() {
    let mut run = Run::new(Start::Fresh).await;
    let kick = run
        .hold(K(A, B), "its delete of the dead row", dead_row_delete())
        .await;
    run.cut(kick).await;
    let s = run.snapshot().await;
    assert!(s.row(B).is_some_and(|r| r.status == "leaving"), "[{s}]");
    let mut first = run
        .hold(J(B), "its delete of the dead row", dead_row_delete())
        .await;
    run.whole(J(B)).await;
    first.stepped.to("its next statement", next()).await;
    run.cut(first).await;
    run.answered(&[(K(A, B), Done), (J(B), Done), (J(B), Unknown)]);
    let s = run.snapshot().await;
    assert!(s.belongs(B), "a join ended a membership [{s}]");
    run.judged().await;
}

/// Mutant G15: a transfer's T3b deletes its owner's row only while it is
/// dead. Once another transfer has rewritten that row as the former
/// owner's, it stays: the former owner keeps their membership (I3).
#[tokio::test]
async fn a_transfer_deletes_only_its_owners_dead_row() {
    let mut run = Run::new(Start::Old).await;
    let (env, gid) = (&run.world.env, run.scene.gid.clone());
    let now = common::protocol::sweep_at();
    legacy::retire(env, &gid, run.scene.actor(A), now).await;
    let late = run
        .hold(T(A, B), "its delete of the dead row", dead_row_delete())
        .await;
    run.whole(T(A, B)).await;
    run.release(late).await;
    run.answered(&[(T(A, B), Done), (T(A, B), Refused(403))]);
    let s = run.snapshot().await;
    assert_eq!(s.group.map(|g| g.0), Some(B), "[{s}]");
    assert!(s.belongs(A), "the former owner lost their row [{s}]");
    run.judged().await;
}

/// Mutant 14: a removal reads the group (W1) before the row (W2), so a row
/// it finds absent is of one who was no member at some instant (P4,
/// I10). Removing a former owner who has held a membership throughout,
/// since before the transfer that made them one, succeeds.
#[tokio::test]
async fn a_removal_reads_the_group_before_the_row() {
    let mut run = Run::new(Start::Fresh).await;
    let gid = run.scene.gid.clone();
    let kick = run
        .hold(K(B, A), "its first read of the group", group_read(gid))
        .await;
    run.whole(T(A, B)).await;
    run.release(kick).await;
    run.answered(&[(T(A, B), Done), (K(B, A), Done)]);
    let s = run.snapshot().await;
    assert!(!s.belongs(A), "[{s}]");
    run.judged().await;
}

/// Mutant 17: only an active membership may be handed the group (T4). A
/// join not yet activated is no membership: a transfer to its actor is
/// `404`, and the join then completes as any other.
#[tokio::test]
async fn a_pending_join_is_not_handed_the_group() {
    let mut run = Run::new(Start::Fresh).await;
    let join = run.hold(J(C), "its activation", activation()).await;
    run.whole(T(A, C)).await;
    run.release(join).await;
    run.answered(&[(T(A, C), Refused(404)), (J(C), Done)]);
    let s = run.snapshot().await;
    assert_eq!(s.group.map(|g| g.0), Some(A), "[{s}]");
    assert!(s.belongs(C), "[{s}]");
    run.judged().await;
}

/// Mutant 33: a member edit whose write's outcome is unknown is proven
/// only by the row bearing the version that write set (section 6). A row
/// found gone proves nothing (another removed it): `503`, and the write,
/// which never reached the database, is never sent again.
#[tokio::test]
async fn an_edit_is_not_proven_by_its_row_being_gone() {
    let mut run = Run::new(Start::Fresh).await;
    let lossy = run.proxy().await;
    let key = run.key(B);
    let row = key.clone();
    let w4: At = Box::new(move |t| {
        t.contains(&format!(".key == \"{row}\"")) && is_write(t) && t.contains(", role: ")
    });
    let mut edit = run.hold_through(&lossy, E(A, B), "its write", w4).await;
    let version = version_set_by(&edit.stepped.text);
    lossy.lose(&version, Loss::Request);
    edit.stepped.to("its proof", row_read(key)).await;
    run.whole(K(A, B)).await;
    run.release(edit).await;
    run.answered(&[(K(A, B), Done), (E(A, B), Unknown)]);
    assert_eq!(lossy.copies(&version), 0, "the write was sent again");
    let s = run.snapshot().await;
    assert!(!s.belongs(B), "[{s}]");
    run.judged().await;
}

/// Mutant G10: the owner's nickname (N) is guarded on the revision it
/// read. One overtaken by another nickname misses and is made afresh, so
/// each nickname set moves the revision on (I9).
#[tokio::test]
async fn each_owner_nickname_moves_the_revision() {
    let mut run = Run::new(Start::Fresh).await;
    let before = run.group().await.expect("the group").revision;
    let n = write_of(Kind::OwnerNickname);
    let late = run.hold(Nk(A), "its write of the nickname", n).await;
    run.whole(Nk(A)).await;
    run.release(late).await;
    run.answered(&[(Nk(A), Done), (Nk(A), Done)]);
    let after = run.group().await.expect("the group").revision;
    assert_eq!(after, before + 2, "I9: two nicknames set");
    run.judged().await;
}

/// Mutant G12: settling the old release's unfinished transfer is guarded
/// on the revision it read. The old release, still running, may set the
/// owner's nickname meanwhile (moving the revision, the transfer still
/// recorded); a settle that read before then misses and is made afresh,
/// so the nickname never changes without the revision moving (I9).
#[tokio::test]
async fn a_settle_never_changes_the_nickname_in_place() {
    let mut run = Run::new(Start::Unsettled).await;
    let (env, gid) = (&run.world.env, run.scene.gid.clone());
    legacy::set_nickname(env, &gid, run.scene.actor(B), Some("Bee")).await;
    let settle = write_of(Kind::Settle);
    let kick = run.hold(K(B, C), "its settle", settle).await;
    let read = run.group().await.expect("the group");
    let env = &run.world.env;
    let old = legacy::set_owner_nickname(env, &read, Some("Vee")).await;
    run.release(kick).await;
    run.answered(&[(K(B, C), Refused(404))]);
    let after = run.group().await.expect("the group");
    assert!(after.transfer.is_none(), "not settled");
    assert_eq!(after.owner_display_name.as_deref(), Some("Bee"));
    assert!(
        after.revision > old.revision,
        "I9: the nickname changed in place"
    );
    run.judged().await;
}

/// Mutant G19: a fence whose outcome is unknown, its group found gone (or
/// being deleted) on the read that would prove it, is `404` (section 6),
/// never taken for done: the removal writes nothing to a group being
/// deleted.
#[tokio::test]
async fn a_lost_fence_of_a_group_being_deleted_is_404() {
    let mut run = Run::new(Start::Fresh).await;
    let lossy = run.proxy().await;
    let transfer = run.hold(T(A, B), "its commit", commit()).await;
    let g = run.group().await.expect("the group");
    let lost = format!(".update({{ revision: {} }})", g.revision + 1);
    let mut kick = run
        .hold_through(&lossy, K(A, B), "its fence", fence())
        .await;
    lossy.lose(&lost, Loss::Request);
    kick.stepped.to("its proof", group_read(g.id.clone())).await;
    let mut delete = run.hold(D(A), "its first write", deleting()).await;
    delete
        .stepped
        .to("the write after it", Box::new(is_write))
        .await;
    let before = run.snapshot().await;
    run.release(kick).await;
    let s = run.snapshot().await;
    let (was, is) = (before.row(B), s.row(B));
    assert!(
        is.is_some_and(|r| r.active) && is.map(|r| &r.version) == was.map(|r| &r.version),
        "the removal wrote B's row [{before}] -> [{s}]"
    );
    run.release(delete).await;
    run.release(transfer).await;
    run.answered(&[
        (K(A, B), Refused(404)),
        (D(A), Done),
        (T(A, B), Refused(404)),
    ]);
    run.judged().await;
}
