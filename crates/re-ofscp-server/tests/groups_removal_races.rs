//! A membership's end interleaved, statement by statement, with ownership
//! transfers and joins (docs/decisions/0020, "T", "W" and "B"): a removal
//! writes only the row version it judged, fences off a transfer that marked
//! that row before it writes, never ends the owner's row, and what answers
//! that the member is out is true.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::gated::{Gated, Held};
use common::groups::{Env, Party, env_with_remotes, join, local};
use common::harness::SIGNED_AT;
use common::invites::{redeem, rows_of_group};
use common::joins::{GROUP_READ, done, group, held_at_the_final_check, patch};
use common::legacy;
use common::members::{activate_row, delete_row, set_role, write_active_row, write_row};
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::ops::GroupError;
use serde_json::json;

/// The commit of an ownership transfer (T5): the one group write naming a
/// new owner.
const COMMIT: &str = ", owner: \"";
/// A group write moving the revision: of those a removal sends, only its
/// fence (W3).
const FENCE: &str = ").update({ revision: ";
/// A removal's one write (W4), ending the row it judged.
const LEAVE: &str = ", status: \"leaving\"";
/// The delete of a row a removal ended (W5).
const CLEAR: &str = "\"leaving\").delete()";
/// A transfer's write of the former owner's row whole (T3d).
const FORMER_OWNERS_ROW: &str = ", status: \"active\", role: ";
/// A read of one actor's row.
const ONE_ROW: &str = "Membership.filter(.key == ";
/// How many writes one removal sends before it gives up (`ROUNDS`, 8, in
/// `groups/removal.rs`; design section 5a.2): each miss spends a round.
const WRITES: usize = 9;

type Transfer = tokio::task::JoinHandle<Result<(), GroupError>>;
type Kick = tokio::task::JoinHandle<Result<(), GroupError>>;

/// `from`'s transfer of `g` to `to`, held at `needle`.
async fn transfer_held_at(
    env: &Env,
    from: &Party,
    to: &Party,
    g: &str,
    needle: &'static str,
) -> (Gated, Held, Transfer) {
    let mut gated = Gated::new(env, needle).await;
    let (groups, by, gid, to) = (gated.groups.clone(), from.id(), g.to_owned(), to.id());
    let transfer = tokio::spawn(async move {
        let changed = groups.change_role(&by, &gid, &to, Ok("owner")).await;
        changed.map(|_| ())
    });
    let held = gated.held().await;
    (gated, held, transfer)
}

/// `from`'s transfer of `g` to `to`, held at its commit: `to`'s row is
/// marked, and `from` has the row they will hold.
async fn transfer_at_its_commit(
    env: &Env,
    from: &Party,
    to: &Party,
    g: &str,
) -> (Gated, Held, Transfer) {
    transfer_held_at(env, from, to, g, COMMIT).await
}

/// Let a held transfer go on, and what it answers.
async fn finish(held: (Gated, Held, Transfer)) -> Result<(), GroupError> {
    let (gated, at, transfer) = held;
    gated.hold(None);
    drop(at);
    done(transfer).await
}

/// Whether `who`'s row of `g` is active, if they have one.
async fn status_of(env: &Env, g: &str, who: &Party) -> Option<bool> {
    let store = &env.state.groups.store;
    let row = store.member_row(g, &who.id()).await.unwrap();
    row.map(|r| r.active)
}

async fn role_of(env: &Env, g: &str, who: &Party) -> Option<String> {
    let store = &env.state.groups.store;
    let row = store.member_row(g, &who.id()).await.unwrap();
    row.map(|r| r.role)
}

async fn owner_of(env: &Env, g: &str) -> re_ofscp_types::Actor {
    let group = env.state.groups.store.group(g).await.unwrap();
    group.unwrap().owner
}

/// Set `who`'s row of `g` to `status` straight in the database, keeping its
/// version, as a removal stopped before deleting the row leaves it.
async fn set_status(env: &Env, g: &str, who: &Party, status: &str) {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&format!("{g} {}", who.actor))
        .raw(").update({ status: ")
        .str(status)
        .raw(", updated_at: ")
        .unix_seconds(SIGNED_AT.unix_timestamp())
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

/// Hand `g` from `from` to `to`, finished.
async fn hand_over(env: &Env, from: &Party, to: &Party, g: &str) {
    let (s, b) = set_role(env, from, g, &to.id().to_string(), "owner").await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// Let the held transfer commit, and bob hand the group back to olive.
async fn there_and_back(
    env: &Env,
    bob: &Party,
    olive: &Party,
    g: &str,
    held: (Gated, Held, Transfer),
) {
    finish(held).await.unwrap();
    hand_over(env, bob, olive, g).await;
}

/// The next query `gated` holds, which must be a fence: the group read
/// before it, and nothing written.
async fn held_at_the_fence(gated: &mut Gated) -> Held {
    let fence = gated.held().await;
    assert!(!fence.text().contains(COMMIT), "{}", fence.text());
    fence
}

/// Olive's kick of bob, held at its fence, while her transfer to him is
/// held at its commit (so his row is marked).
async fn kick_at_the_fence(
    env: &Env,
    olive: &Party,
    bob: &Party,
) -> (String, Gated, Held, Kick, (Gated, Held, Transfer)) {
    let g = group(env, olive, "private", "invite").await;
    join(env, &g, bob, "member").await;
    let transfer = transfer_at_its_commit(env, olive, bob, &g).await;
    let mut gated = Gated::new(env, FENCE).await;
    let (groups, by, gid, who) = (gated.groups.clone(), olive.id(), g.clone(), bob.id());
    let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let fence = held_at_the_fence(&mut gated).await;
    (g, gated, fence, kick, transfer)
}

/// Let `held` and everything after it through.
fn resume(gated: &Gated, held: Held) {
    gated.hold(None);
    drop(held);
}

/// A redeemer is refused while their row, which a transfer marked, is
/// being taken back; before the take-back's fence the transfer commits
/// (and, in one case, bob hands the group back, his row rewritten whole as
/// the former owner's). The take-back ends nothing: the row is not its own
/// join's any more, or is the owner's. Bob is a member (or the owner) by
/// his use of the invite, which stays spent, and the join, which cannot
/// know what became of its membership, answers `503` (design section 9).
#[tokio::test]
async fn a_redeemer_handed_the_group_before_the_fence_keeps_their_slot() {
    for back in [false, true] {
        let env = env_with_remotes(&[]).await;
        let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
        let carol = local(&env, "carol").await;
        let (g, t, mut gated, read, redeeming) = held_at_the_final_check(&env, &olive, &bob).await;
        patch(&env, &olive, &g, json!({"roles": []})).await;
        let transfer = transfer_at_its_commit(&env, &olive, &bob, &g).await;
        gated.hold(Some(FENCE));
        drop(read);
        let fence = held_at_the_fence(&mut gated).await;
        if back {
            there_and_back(&env, &bob, &olive, &g, transfer).await;
        } else {
            finish(transfer).await.unwrap();
        }
        resume(&gated, fence);
        let err = done(redeeming).await.unwrap_err();
        assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
        assert_eq!(
            status_of(&env, &g, &bob).await,
            Some(true),
            "still bob's row"
        );
        let owner = if back { &olive } else { &bob };
        assert_eq!(owner_of(&env, &g).await, owner.id());
        assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 1);
        let (s, b) = redeem(&env, Some(&carol), &t).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
    }
}

/// Bob was handed the group and handed it back before the kick's fence: the
/// fence misses, the kick judges bob's row again (now the `admin` row he
/// holds as the former owner), and ends that.
#[tokio::test]
async fn a_kick_whose_fence_missed_judges_the_row_again() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    there_and_back(&env, &bob, &olive, &g, transfer).await;
    assert_eq!(role_of(&env, &g, &bob).await.as_deref(), Some("admin"));
    resume(&gated, fence);
    done(kick).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
    assert_eq!(owner_of(&env, &g).await, olive.id());
}

/// The transfer committed before the fence: bob owns the group, and the
/// kick, judging again, never ends his row, dormant while he owns it.
#[tokio::test]
async fn a_kick_after_the_transfer_committed_never_removes_the_new_owner() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    finish(transfer).await.unwrap();
    resume(&gated, fence);
    let err = done(kick).await.unwrap_err();
    assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
    assert_eq!(owner_of(&env, &g).await, bob.id());
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
}

/// The fence lands first: bob is out at once, without waiting for the
/// transfer, which can no longer commit.
#[tokio::test]
async fn a_kick_fences_off_a_stalled_transfer() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    resume(&gated, fence);
    done(kick).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
    let refused = finish(transfer).await;
    assert!(
        matches!(refused, Err(GroupError::NotFound(_))),
        "{refused:?}"
    );
    assert_eq!(owner_of(&env, &g).await, olive.id());
    assert_eq!(status_of(&env, &g, &bob).await, None);
}

/// The fence lands but its answer is lost: a group read past the revision
/// it was guarded on proves it, so the kick goes on and bob is out; the
/// transfer can no longer commit.
#[tokio::test]
async fn a_kick_whose_fence_answer_is_lost_is_proven_by_the_revision() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    gated.hold(None);
    fence.lose_answer();
    done(kick).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
    let refused = finish(transfer).await;
    assert!(
        matches!(refused, Err(GroupError::NotFound(_))),
        "{refused:?}"
    );
    assert_eq!(owner_of(&env, &g).await, olive.id());
}

/// The fence never reaches the database, and nothing proves it did: the
/// kick answers `503` and has changed nothing, so the transfer it did not
/// fence off still commits.
#[tokio::test]
async fn a_kick_that_cannot_fence_changes_nothing() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    gated.hold(None);
    fence.cut();
    let err = done(kick).await.unwrap_err();
    assert!(matches!(err, GroupError::Unknown(_)), "{err:?}");
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
    finish(transfer).await.unwrap();
    assert_eq!(owner_of(&env, &g).await, bob.id());
}

/// The group went before the fence, its memberships with it: the fence
/// misses, and the kick, reading the group again, finds none (`404`).
#[tokio::test]
async fn a_kick_from_a_group_deleted_before_the_fence_is_not_found() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, (tr, commit, transfer)) =
        kick_at_the_fence(&env, &olive, &bob).await;
    tr.hold(None);
    commit.cut();
    let unknown = done(transfer).await;
    assert!(
        matches!(unknown, Err(GroupError::Unknown(_))),
        "{unknown:?}"
    );
    let path = format!("/api/groups/{g}");
    let (s, b) = common::groups::call(&env, Some(&olive), "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    let purged = async {
        while status_of(&env, &g, &bob).await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), purged)
        .await
        .unwrap();
    resume(&gated, fence);
    let err = done(kick).await.unwrap_err();
    assert!(
        matches!(err, GroupError::NotFound("no such group")),
        "{err:?}"
    );
}

/// A join activated between the two statements that look for its row, by
/// status, is removed all the same.
#[tokio::test]
async fn a_member_activated_while_they_are_removed_is_removed() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    let now = SIGNED_AT.unix_timestamp();
    assert!(write_row(&env, &g, &bob.id(), "member", now).await);
    let mut gated = Gated::new(&env, ".status == \"pending\"").await;
    let (groups, gid, who) = (gated.groups.clone(), g.clone(), bob.id());
    let removing = tokio::spawn(async move { groups.remove_member(&gid, &who).await });
    let pending = gated.held().await;
    assert!(activate_row(&env, &g, &bob.id()).await);
    gated.hold(None);
    drop(pending);
    done(removing).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
}

/// A row a removal left `leaving` (stopped before deleting it) is dead:
/// nothing brings it back, so another removal finds no membership in it and
/// answers at once, leaving it to the sweeper.
#[tokio::test]
async fn a_removal_finds_no_membership_in_a_row_left_leaving() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    join(&env, &g, &bob, "member").await;
    set_status(&env, &g, &bob, "leaving").await;
    let (groups, gid, who) = (env.state.groups.clone(), g.clone(), bob.id());
    let removing = tokio::spawn(async move { groups.remove_member(&gid, &who).await });
    done(removing).await.unwrap();
    let kicked = env.state.groups.kick(&olive.id(), &g, &bob.id()).await;
    assert!(matches!(kicked, Err(GroupError::NotFound(_))), "{kicked:?}");
    assert_eq!(status_of(&env, &g, &bob).await, Some(false));
}

/// What a removal answers when there is no membership to end: it is done,
/// also where an ended row is left, but the owner is not out.
#[tokio::test]
async fn a_removal_with_nothing_to_remove() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    let groups = &env.state.groups;
    groups.remove_member(&g, &bob.id()).await.unwrap();
    join(&env, &g, &bob, "member").await;
    set_status(&env, &g, &bob, "ended").await;
    groups.remove_member(&g, &bob.id()).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, Some(false));
    let removed = groups.remove_member(&g, &olive.id()).await;
    assert!(
        matches!(removed, Err(GroupError::Conflict(_))),
        "{removed:?}"
    );
    // Nor anyone in a group that is gone.
    groups.remove_member("grp_none", &bob.id()).await.unwrap();
}

/// Olive's kick of bob, as a `role`, held at its write, in a group olive
/// has handed him meanwhile: his row is still there, marked and dormant.
async fn removal_of_a_new_owner(
    env: &Env,
    olive: &Party,
    bob: &Party,
    role: &str,
) -> (String, Gated, Held, Kick) {
    let g = group(env, olive, "private", "invite").await;
    join(env, &g, bob, role).await;
    let mut gated = Gated::new(env, LEAVE).await;
    let (groups, by, gid, who) = (gated.groups.clone(), olive.id(), g.clone(), bob.id());
    let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let leave = gated.held().await;
    hand_over(env, olive, bob, &g).await;
    assert_eq!(status_of(env, &g, bob).await, Some(true));
    (g, gated, leave, kick)
}

/// Bob hands the group back after the kick's write missed and before it
/// reads the group again: the kick judges the `admin` row he holds by then,
/// and ends that one.
#[tokio::test]
async fn a_kick_overtaken_by_a_hand_back_ends_the_row_held_then() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, mut gated, leave, kick) = removal_of_a_new_owner(&env, &olive, &bob, "member").await;
    gated.hold(Some(GROUP_READ));
    drop(leave);
    let read = gated.held().await;
    hand_over(&env, &bob, &olive, &g).await;
    assert_eq!(role_of(&env, &g, &bob).await.as_deref(), Some("admin"));
    resume(&gated, read);
    done(kick).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
}

/// The group goes to bob and back between the kick's read of his row and
/// its fence: the fence finds the same owner, and lands, but the write is
/// guarded on the version the kick judged, which the transfers replaced.
/// So mia, who may remove a member but not an `admin`, removes no one.
#[tokio::test]
async fn a_kick_is_not_fooled_by_the_same_owner_before_and_after_its_fence() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let mia = local(&env, "mia").await;
    let g = group(&env, &olive, "private", "invite").await;
    let perms = json!({
        "manage": ["admin"],
        "moderate": ["admin", "editor"],
        "post": ["admin", "editor", "member"],
    });
    patch(&env, &olive, &g, json!({ "permissions": perms })).await;
    join(&env, &g, &mia, "editor").await;
    join(&env, &g, &bob, "member").await;
    // Marked as the old release marked a row, so the kick fences.
    legacy::mark(&env, &g, &bob.id(), "xfr_old").await;
    let mut gated = Gated::new(&env, ONE_ROW).await;
    let (groups, by, gid, who) = (gated.groups.clone(), mia.id(), g.clone(), bob.id());
    let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let key = format!("{g} {}", bob.actor);
    let mut read = gated.held().await;
    while !read.text().contains(&key) {
        drop(read);
        read = gated.held().await;
    }
    // Past bob's row: the next group read is the fence's.
    gated.hold(Some(GROUP_READ));
    drop(read);
    let fence_read = gated.held().await;
    hand_over(&env, &olive, &bob, &g).await;
    hand_over(&env, &bob, &olive, &g).await;
    resume(&gated, fence_read);
    let err = done(kick).await.unwrap_err();
    assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
    assert_eq!(role_of(&env, &g, &bob).await.as_deref(), Some("admin"));
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
}

/// A group that changes hands and back before every write of the kick is a
/// conflict once the kick has spent its rounds; bob stays.
#[tokio::test]
async fn a_kick_overtaken_every_time_is_a_conflict() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "private", "invite").await;
    join(&env, &g, &bob, "member").await;
    let mut gated = Gated::new(&env, LEAVE).await;
    let (groups, by, gid, who) = (gated.groups.clone(), olive.id(), g.clone(), bob.id());
    let mut kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let mut overtaken = 0;
    let outcome = loop {
        tokio::select! {
            kicked = &mut kick => break kicked.unwrap(),
            leave = gated.held() => {
                hand_over(&env, &olive, &bob, &g).await;
                hand_over(&env, &bob, &olive, &g).await;
                overtaken += 1;
                drop(leave);
            }
        }
    };
    assert!(
        matches!(outcome, Err(GroupError::Conflict(_))),
        "{outcome:?}"
    );
    assert_eq!(overtaken, WRITES);
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
}

/// An owner handing the group on has their row written whole (`admin`,
/// active) before that commits. A kick that judged bob's row before he
/// owned the group never ends it: it reads the group again and finds him
/// the owner (`403`), and the transfer commits.
#[tokio::test]
async fn a_kick_never_ends_the_row_of_an_owner_handing_on() {
    for role in ["admin", "member"] {
        let env = env_with_remotes(&[]).await;
        let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
        let (g, kicking, leave, kick) = removal_of_a_new_owner(&env, &olive, &bob, role).await;
        let transfer = transfer_at_its_commit(&env, &bob, &olive, &g).await;
        assert_eq!(role_of(&env, &g, &bob).await.as_deref(), Some("admin"));
        resume(&kicking, leave);
        let err = done(kick).await.unwrap_err();
        assert!(matches!(err, GroupError::Forbidden(_)), "{role} {err:?}");
        finish(transfer).await.unwrap();
        assert_eq!(status_of(&env, &g, &bob).await, Some(true));
        assert_eq!(owner_of(&env, &g).await, olive.id());
    }
}

/// An owner without a row is given one `pending` while a transfer prepares
/// it. No removal ends it: they own the group (`409`), and the transfer
/// goes on to make it their membership.
#[tokio::test]
async fn a_removal_never_ends_the_pending_row_a_transfer_prepares() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "private", "invite").await;
    join(&env, &g, &bob, "member").await;
    let transfer = transfer_held_at(&env, &olive, &bob, &g, FORMER_OWNERS_ROW).await;
    assert_eq!(status_of(&env, &g, &olive).await, Some(false));
    let removed = env.state.groups.remove_member(&g, &olive.id()).await;
    assert!(
        matches!(removed, Err(GroupError::Conflict(_))),
        "{removed:?}"
    );
    assert_eq!(status_of(&env, &g, &olive).await, Some(false));
    finish(transfer).await.unwrap();
    assert_eq!(status_of(&env, &g, &olive).await, Some(true));
    assert_eq!(role_of(&env, &g, &olive).await.as_deref(), Some("admin"));
}

/// A row replaced after a removal judged it (here by one the old release
/// wrote, without a version) is not the one it judged: its write misses,
/// and it judges the new row (stamping it first), and ends that.
#[tokio::test]
async fn a_removal_whose_row_was_replaced_judges_the_new_one() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "private", "invite").await;
    join(&env, &g, &bob, "member").await;
    let mut gated = Gated::new(&env, LEAVE).await;
    let (groups, gid, who) = (gated.groups.clone(), g.clone(), bob.id());
    let removing = tokio::spawn(async move { groups.remove_member(&gid, &who).await });
    let first = gated.held().await;
    delete_row(&env, &g, &bob.id()).await;
    let now = SIGNED_AT.unix_timestamp();
    write_active_row(&env, &g, &bob.id(), "member", now).await;
    drop(first);
    // The first write missed: a second, on the new row.
    let second = gated.held().await;
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
    resume(&gated, second);
    done(removing).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
}

/// Another removal ends bob's row before the kick's fence, and stops short
/// of deleting it in one case: the kick's fence misses, it finds no
/// membership (`404`), and writes nothing; the dead row is not brought
/// back. The transfer, fenced off, cannot commit.
#[tokio::test]
async fn a_kick_whose_member_another_removal_ended_is_not_found() {
    for leftover in [false, true] {
        let env = env_with_remotes(&[]).await;
        let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
        let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
        let mut other = Gated::new(&env, CLEAR).await;
        let (groups, gid, who) = (other.groups.clone(), g.clone(), bob.id());
        let removing = tokio::spawn(async move { groups.remove_member(&gid, &who).await });
        let clear = other.held().await;
        other.hold(None);
        if leftover {
            clear.cut();
        } else {
            drop(clear);
        }
        done(removing).await.unwrap();
        resume(&gated, fence);
        let err = done(kick).await.unwrap_err();
        assert!(matches!(err, GroupError::NotFound(_)), "{err:?}");
        let left = leftover.then_some(false);
        assert_eq!(status_of(&env, &g, &bob).await, left);
        let refused = finish(transfer).await;
        assert!(
            matches!(refused, Err(GroupError::NotFound(_))),
            "{refused:?}"
        );
        assert_eq!(owner_of(&env, &g).await, olive.id());
    }
}
