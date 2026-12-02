//! Known failures by name, of outcomes and readers (design sections 5a, 6
//! and 8): a write known to have had no effect starts its operation over;
//! one whose outcome is unknown is answered as section 5a says; and a
//! reader that races a transfer still shows the new owner their group.
//! Each test names the mutation sweep's mutant it stands against (`H…`
//! for an outcome taken for the other kind, 29 for the readers).

mod common;

use std::time::Duration;

use common::gated::Gated;
use common::known::{At, group_read, write_of};
use common::known_run::Run;
use common::legacy;
use common::lost::Kind;
use common::protocol::{Answer, Op, Start, Who, sweep_at};
use common::proxy::Loss;
use re_ofscp_server::db::ONE_OBJECT_WRITE_ATTEMPTS;

use Answer::{Ok as Done, Refused, Unknown};
use Op::{D, J, K, Nk, T};
use Who::{A, B, C};

/// The text of a delete of a dead (`leaving`) row: T3b's, J1's or W5's.
const DEAD_ROW_DELETE: &str = "\"leaving\").delete()";
/// The text of J3's delete of a join's own pending row.
const PENDING_DELETE: &str = "\"pending\").delete()";

/// Every copy `write_one_object` sends of one write.
fn every_copy() -> usize {
    usize::try_from(ONE_OBJECT_WRITE_ATTEMPTS).unwrap()
}

/// A run from the old release's state whose owner A has a dead row, as
/// that release's removal could leave one (`legacy::retire`).
async fn owner_with_a_dead_row() -> Run {
    let run = Run::new(Start::Old).await;
    let (env, gid) = (&run.world.env, &run.scene.gid);
    legacy::retire(env, gid, run.scene.actor(A), sweep_at()).await;
    run
}

/// A run whose member B has been removed and left a dead row.
async fn member_with_a_dead_row() -> Run {
    let mut run = Run::new(Start::Fresh).await;
    let w5 = write_of(Kind::DeleteLeaving);
    let kick = run.hold(K(A, B), "its delete of the dead row", w5).await;
    run.cut(kick).await;
    let s = run.snapshot().await;
    assert!(s.row(B).is_some_and(|r| r.status == "leaving"), "[{s}]");
    run
}

/// Mutant H4: a write of the group the database refused as a conflict on
/// every copy is known to have had no effect (section 5a.4): the
/// operation starts over and, alone, succeeds; it is never `503`.
#[tokio::test]
async fn a_group_write_refused_as_a_conflict_starts_over() {
    let mut run = Run::new(Start::Fresh).await;
    let before = run.group().await.expect("the group").revision;
    let busy = run.proxy().await;
    busy.contend("owner_display_name: ");
    let groups = run.over(&busy);
    run.whole_over(&groups, Nk(A)).await;
    run.answered(&[(Nk(A), Done)]);
    assert_eq!(busy.refused(), every_copy());
    let after = run.group().await.expect("the group").revision;
    assert_eq!(after, before + 1);
    run.judged().await;
}

/// Mutant H6: T3b's delete refused as a conflict on every copy is known
/// to have had no effect: the transfer starts over and succeeds.
#[tokio::test]
async fn a_dead_row_delete_refused_as_a_conflict_starts_the_transfer_over() {
    let mut run = owner_with_a_dead_row().await;
    let busy = run.proxy().await;
    busy.contend(DEAD_ROW_DELETE);
    let groups = run.over(&busy);
    run.whole_over(&groups, T(A, B)).await;
    run.answered(&[(T(A, B), Done)]);
    assert_eq!(busy.refused(), every_copy());
    let s = run.snapshot().await;
    assert_eq!(s.group.map(|g| g.0), Some(B), "[{s}]");
    assert!(s.belongs(A), "[{s}]");
    run.judged().await;
}

/// Mutant H5: T3b's delete whose answer is lost is `503` (section 5a.1),
/// never taken for a miss and gone on from; it was sent once, and the
/// group is not handed on.
#[tokio::test]
async fn a_lost_dead_row_delete_ends_the_transfer_unknown() {
    let mut run = owner_with_a_dead_row().await;
    let lossy = run.proxy().await;
    lossy.lose(DEAD_ROW_DELETE, Loss::Answer);
    let groups = run.over(&lossy);
    run.whole_over(&groups, T(A, B)).await;
    run.answered(&[(T(A, B), Unknown)]);
    assert_eq!(lossy.copies(DEAD_ROW_DELETE), 1);
    let s = run.snapshot().await;
    assert_eq!(s.group.map(|g| g.0), Some(A), "[{s}]");
    run.judged().await;
}

/// Mutant H7: J1's delete of its actor's dead row whose answer is lost is
/// `503` (section 5a.1), never taken for a miss and gone on from: the
/// join writes nothing more, sent that delete once, and its actor is no
/// member.
#[tokio::test]
async fn a_lost_dead_row_delete_ends_the_join_unknown() {
    let mut run = member_with_a_dead_row().await;
    let lossy = run.proxy().await;
    lossy.lose(DEAD_ROW_DELETE, Loss::Answer);
    let groups = run.over(&lossy);
    run.whole_over(&groups, J(B)).await;
    run.answered(&[(K(A, B), Done), (J(B), Unknown)]);
    assert_eq!(lossy.copies(DEAD_ROW_DELETE), 1);
    let s = run.snapshot().await;
    assert!(s.row(B).is_none(), "[{s}]");
    run.judged().await;
}

/// Mutant H10: a join refused at J3 whose delete of its own pending row
/// the database refused as a conflict on every copy is known to leave
/// nothing (only J4 could activate that row): it answers its refusal,
/// never `503`.
#[tokio::test]
async fn a_withdrawal_refused_as_a_conflict_answers_the_refusal() {
    let mut run = Run::new(Start::Fresh).await;
    let busy = run.proxy().await;
    let gid = run.scene.gid.clone();
    let j2: At = Box::new(|t| t.contains("Membership.create("));
    let mut join = run.hold_through(&busy, J(C), "its pending row", j2).await;
    join.stepped
        .to("its read of the group again", group_read(gid))
        .await;
    run.whole(D(A)).await;
    busy.contend(PENDING_DELETE);
    run.release(join).await;
    run.answered(&[(D(A), Done), (J(C), Refused(404))]);
    assert_eq!(busy.refused(), every_copy());
    run.judged().await;
}

/// Mutant 29 (`belonging`): a member who becomes the owner while their
/// groups are read finds that group among them, as its owner (section 8).
#[tokio::test]
async fn a_new_owner_finds_the_group_among_theirs() {
    let mut run = Run::new(Start::Fresh).await;
    let env = &run.world.env;
    let mut gated = Gated::new(env, " && (.group_id == ").await;
    let (groups, b) = (gated.groups.clone(), run.scene.actor(B).clone());
    let reading = tokio::spawn(async move { groups.hosted_entries(&b).await });
    let held = gated.held().await;
    run.whole(T(A, B)).await;
    gated.hold(None);
    drop(held);
    let entries = reading.await.unwrap().unwrap();
    let gid = &run.scene.gid;
    let entry = entries.iter().find(|e| e.group_id == *gid);
    assert_eq!(entry.map(|e| e.role.as_str()), Some("owner"));
    run.answered(&[(T(A, B), Done)]);
    run.judged().await;
}

/// Mutant 29 (`hosted_entry`): one who becomes the owner while their entry
/// for the group is read finds it, as its owner, even with no row of
/// theirs left (the old release's transfer deleted the new owner's row
/// on finishing).
#[tokio::test]
async fn a_new_owner_without_a_row_finds_their_entry() {
    let run = Run::new(Start::Old).await;
    let (env, gid) = (&run.world.env, run.scene.gid.clone());
    let b = run.scene.actor(B).clone();
    let store = &env.state.groups.store;
    let row = store.member_row(&gid, &b).await.unwrap().expect("B's row");
    let mark = row.version.clone().expect("the old release's mark");
    let joined = re_ofscp_server::timefmt::unix(&row.joined_at).unwrap();
    let mut gated = Gated::new(env, " && .actor == ").await;
    let (groups, reader, id) = (gated.groups.clone(), b.clone(), gid.clone());
    let reading = tokio::spawn(async move { groups.hosted_entry(&reader, &id).await });
    let held = gated.held().await;
    let read = store.group(&gid).await.unwrap().expect("the group");
    let handed = legacy::commit(env, &read, &b, joined, &mark, sweep_at()).await;
    assert!(handed.is_some(), "the old release's commit missed");
    legacy::remove_transferred(env, &gid, &b, &mark).await;
    gated.hold(None);
    drop(held);
    let read = tokio::time::timeout(Duration::from_secs(10), reading).await;
    let entry = read.expect("the read hung").unwrap().unwrap();
    assert_eq!(entry.map(|e| e.role), Some("owner".to_owned()));
}
