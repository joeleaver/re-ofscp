//! A membership's end interleaved, statement by statement, with ownership
//! transfers and joins (docs/decisions/0020, *Ending a membership*): what
//! answers that the member is out is true, and nothing else does.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::gated::{Gated, Held};
use common::groups::{Env, Party, env_with_remotes, join, local};
use common::harness::SIGNED_AT;
use common::invites::{redeem, rows_of_group};
use common::joins::{GROUP_READ, done, group, held_at_the_final_check, patch};
use common::members::{activate_row, set_role, write_row};
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::ops::GroupError;

/// The commit of an ownership transfer.
const TRANSFER: &str = ", transfer_from: ";

type Transfer = tokio::task::JoinHandle<Result<(), GroupError>>;

/// Olive's transfer of `g` to bob, held at its commit (bob's row marked).
async fn transfer_at_its_commit(
    env: &Env,
    olive: &Party,
    bob: &Party,
    g: &str,
) -> (Gated, Held, Transfer) {
    let mut gated = Gated::new(env, TRANSFER).await;
    let (groups, by, gid, to) = (gated.groups.clone(), olive.id(), g.to_owned(), bob.id());
    let transfer = tokio::spawn(async move {
        let changed = groups.change_role(&by, &gid, &to, Ok("owner")).await;
        changed.map(|_| ())
    });
    let commit = gated.held().await;
    (gated, commit, transfer)
}

async fn status_of(env: &Env, g: &str, who: &Party) -> Option<bool> {
    let row = env
        .state
        .groups
        .store
        .member_row(g, &who.id())
        .await
        .unwrap();
    row.map(|r| r.active)
}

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

/// Let the held transfer commit, and bob hand the group back to olive.
async fn there_and_back(env: &Env, bob: &Party, g: &str, held: (Gated, Held, Transfer)) {
    let (gated, commit, transfer) = held;
    gated.hold(None);
    drop(commit);
    done(transfer).await.unwrap();
    let (s, b) = set_role(env, bob, g, "olive", "owner").await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// Let `held` statements go on until bob's row is retired, and hold there:
/// at the read that fences the transfer.
async fn held_at_the_fence(env: &Env, g: &str, bob: &Party, gated: &mut Gated) -> Held {
    for _ in 0..10 {
        let read = gated.held().await;
        if status_of(env, g, bob).await == Some(false) {
            return read;
        }
        drop(read);
    }
    panic!("the row was never retired");
}

/// A redeemer is refused and their row, which a transfer marked, retired;
/// before the fence the transfer commits and bob hands the group back. He
/// is a member by his use of the invite, which stays spent: giving it back
/// would admit one member too many.
#[tokio::test]
async fn a_redeemer_handed_the_group_before_the_fence_keeps_their_slot() {
    // The hand-back's row as it is, and as one being removed in the same
    // second: told apart from the retired one by the transfer alone.
    for leaving in [false, true] {
        let env = env_with_remotes(&[]).await;
        let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
        let carol = local(&env, "carol").await;
        let (g, t, mut gated, read, redeeming) = held_at_the_final_check(&env, &olive, &bob).await;
        patch(&env, &olive, &g, serde_json::json!({"roles": []})).await;
        let transfer = transfer_at_its_commit(&env, &olive, &bob, &g).await;
        gated.hold(Some(GROUP_READ));
        drop(read);
        let fence = held_at_the_fence(&env, &g, &bob, &mut gated).await;
        there_and_back(&env, &bob, &g, transfer).await;
        if leaving {
            set_status(&env, &g, &bob, "leaving").await;
        }
        gated.hold(None);
        drop(fence);
        let err = done(redeeming).await.unwrap_err();
        assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
        let active = status_of(&env, &g, &bob).await;
        assert_eq!(active, Some(!leaving), "still bob's row");
        assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 1);
        let (s, b) = redeem(&env, Some(&carol), &t).await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
    }
}

type Kick = tokio::task::JoinHandle<Result<(), GroupError>>;

/// Olive's kick of bob, held at its fence, while her transfer to him is
/// held at its commit.
async fn kick_at_the_fence(
    env: &Env,
    olive: &Party,
    bob: &Party,
) -> (String, Gated, Held, Kick, (Gated, Held, Transfer)) {
    let g = group(env, olive, "private", "invite").await;
    join(env, &g, bob, "member").await;
    let transfer = transfer_at_its_commit(env, olive, bob, &g).await;
    let mut gated = Gated::new(env, GROUP_READ).await;
    let (groups, by, gid, who) = (gated.groups.clone(), olive.id(), g.clone(), bob.id());
    let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let fence = held_at_the_fence(env, &g, bob, &mut gated).await;
    (g, gated, fence, kick, transfer)
}

/// A kick overtaken the same way says so rather than that bob is out.
#[tokio::test]
async fn a_kick_of_a_member_handed_the_group_before_the_fence_is_a_conflict() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    there_and_back(&env, &bob, &g, transfer).await;
    gated.hold(None);
    drop(fence);
    let err = done(kick).await.unwrap_err();
    assert!(matches!(err, GroupError::Conflict(_)), "{err:?}");
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
}

/// A transfer still under way holds the group's next revision: the kick
/// cannot rule it out, so it puts bob's membership back and says so.
#[tokio::test]
async fn a_kick_that_cannot_fence_puts_the_membership_back() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, _transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    gated.hold(None);
    drop(fence);
    let err = done(kick).await.unwrap_err();
    assert!(matches!(err, GroupError::Conflict(_)), "{err:?}");
    assert_eq!(status_of(&env, &g, &bob).await, Some(true));
}

/// Once its claim of that revision is stale, the kick fences it off: bob
/// is out, and the transfer can no longer commit.
#[tokio::test]
async fn a_kick_fences_off_a_stalled_transfer() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, transfer) = kick_at_the_fence(&env, &olive, &bob).await;
    env.clock.set(SIGNED_AT + time::Duration::hours(1));
    gated.hold(None);
    drop(fence);
    done(kick).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);
    let (tr, commit, transfer) = transfer;
    tr.hold(None);
    drop(commit);
    done(transfer).await.unwrap_err();
    let group = env.state.groups.store.group(&g).await.unwrap();
    assert_eq!(group.unwrap().owner, olive.id());
    assert_eq!(status_of(&env, &g, &bob).await, None);
}

/// The transfer committed first: bob owns the group, and his row is put
/// back as the transfer needs it.
#[tokio::test]
async fn a_kick_after_the_transfer_committed_is_a_conflict() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, (tr, commit, transfer)) =
        kick_at_the_fence(&env, &olive, &bob).await;
    // Held again before the transfer ends bob's row.
    tr.hold(Some("Membership.filter("));
    drop(commit);
    while env
        .state
        .groups
        .store
        .group(&g)
        .await
        .unwrap()
        .unwrap()
        .owner
        != bob.id()
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    gated.hold(None);
    drop(fence);
    let err = done(kick).await.unwrap_err();
    assert!(matches!(err, GroupError::Conflict(_)), "{err:?}");
    assert_ne!(status_of(&env, &g, &bob).await, Some(false), "left leaving");
    transfer.abort();
}

/// The group went meanwhile, its memberships with it: bob is out.
#[tokio::test]
async fn a_kick_from_a_group_deleted_before_the_fence_succeeds() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let (g, gated, fence, kick, (tr, commit, transfer)) =
        kick_at_the_fence(&env, &olive, &bob).await;
    transfer.abort();
    tr.hold(None);
    commit.cut();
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
    gated.hold(None);
    drop(fence);
    done(kick).await.unwrap();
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

/// A row another removal holds `leaving` may yet be put back: a removal
/// answers only once it has not been, or has removed it itself.
#[tokio::test]
async fn a_removal_waits_for_another_that_may_put_the_member_back() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    join(&env, &g, &bob, "member").await;
    set_status(&env, &g, &bob, "leaving").await;
    let (groups, gid, who) = (env.state.groups.clone(), g.clone(), bob.id());
    let mut removing = tokio::spawn(async move { groups.remove_member(&gid, &who).await });
    let early = tokio::time::timeout(Duration::from_millis(100), &mut removing).await;
    assert!(early.is_err(), "answered while the row may come back");
    set_status(&env, &g, &bob, "active").await;
    done(removing).await.unwrap();
    assert_eq!(status_of(&env, &g, &bob).await, None);

    // Never let go of, it is a conflict, in bounded time.
    join(&env, &g, &bob, "member").await;
    set_status(&env, &g, &bob, "leaving").await;
    let removed = env.state.groups.remove_member(&g, &bob.id()).await;
    assert!(
        matches!(removed, Err(GroupError::Conflict(_))),
        "{removed:?}"
    );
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
}
