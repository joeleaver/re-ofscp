//! Joins interleaved, statement by statement, with changes to what admits
//! them and with other joins of the same actor (spec §5.6, §5.7;
//! docs/decisions/0019, 0020). The join runs over a database behind a proxy
//! that holds one of its queries while the change is made, so each test
//! pins the one re-check that answers it. `groups_admission.rs` has the
//! changes made once the membership is announced.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::gated::{Gated, Held};
use common::groups::{Env, Party, call, create_group, env_with_remotes, id, join, local};
use common::harness::SIGNED_AT;
use common::invites::{create_invite, redeem, rows_of_group, token, uses};
use common::members::{group_with_policy, join_http, set_role, write_active_row, write_row};
use re_ofscp_server::groups::AccessChange;
use re_ofscp_server::groups::invites::Redeemed;
use re_ofscp_server::groups::model::Handover;
use re_ofscp_server::groups::ops::GroupError;
use re_ofscp_server::timefmt;
use serde_json::{Value, json};
use tokio::sync::broadcast::Receiver;

/// Writes a join's pending row.
const CREATE: &str = "Membership.create(";
/// Makes it active. (Nothing else a join sends writes a status first.)
const ACTIVATE: &str = ".update({ status: ";
const GROUP_READ: &str = "Group.filter(";

async fn done<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the join never ended")
        .unwrap()
}

fn announced(changes: &mut Receiver<AccessChange>) -> usize {
    let mut n = 0;
    while changes.try_recv().is_ok() {
        n += 1;
    }
    n
}

async fn group(env: &Env, owner: &Party, tier: &str, policy: &str) -> String {
    let extra = json!({"roles": [{"name": "editor"}]});
    id(&create_group(env, owner, group_with_policy(tier, policy, extra)).await)
}

async fn patch(env: &Env, owner: &Party, g: &str, body: Value) {
    let path = format!("/api/groups/{g}");
    let (s, b) = call(env, Some(owner), "PATCH", &path, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

async fn pending_requests(env: &Env, owner: &Party, g: &str) -> Value {
    let path = format!("/api/groups/{g}/requests");
    let (s, page) = call(env, Some(owner), "GET", &path, None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    page["items"].clone()
}

#[tokio::test]
async fn an_open_join_overtaken_before_its_activation_is_never_announced() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    let mut gated = Gated::new(&env, CREATE).await;
    let mut changes = gated.groups.subscribe_changes();
    let (groups, who, gid) = (gated.groups.clone(), bob.id(), g.clone());
    let joining = tokio::spawn(async move { groups.join(&who, &gid, b"").await });
    let create = gated.held().await;
    patch(&env, &olive, &g, json!({"joinPolicy": "invite"})).await;
    drop(create);
    let err = done(joining).await.unwrap_err();
    assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
    // Taken back while still pending: no one was told of a membership.
    assert_eq!(announced(&mut changes), 0);
    assert_eq!(rows_of_group(&env, "Membership", &g).await, 0);
}

#[tokio::test]
async fn an_approval_overtaken_before_its_activation_is_never_announced() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "request").await;
    let (_, r) = join_http(&env, &bob, &g, None).await;
    let mut gated = Gated::new(&env, CREATE).await;
    let mut changes = gated.groups.subscribe_changes();
    let (groups, by, gid, rid) = (gated.groups.clone(), olive.id(), g.clone(), id(&r));
    let approving = tokio::spawn(async move { groups.approve_request(&by, &gid, &rid).await });
    let create = gated.held().await;
    patch(&env, &olive, &g, json!({"tier": "private"})).await;
    drop(create);
    let err = done(approving).await.unwrap_err();
    assert!(matches!(err, GroupError::Conflict(_)), "{err:?}");
    assert_eq!(announced(&mut changes), 0);
    assert_eq!(rows_of_group(&env, "Membership", &g).await, 0);
    assert_eq!(pending_requests(&env, &olive, &g).await, json!([r]));
}

#[tokio::test]
async fn approving_a_member_judges_the_policy_again() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "request").await;
    let (_, r) = join_http(&env, &bob, &g, None).await;
    // A member with a request still pending: written straight to the
    // store, as every route drops the request.
    let now = SIGNED_AT.unix_timestamp();
    write_active_row(&env, &g, &bob.id(), "member", now).await;

    // Held once the group, and so its policy, has been read.
    let mut gated = Gated::new(&env, "JoinRequest.filter(").await;
    let (groups, by, gid, rid) = (gated.groups.clone(), olive.id(), g.clone(), id(&r));
    let approving = tokio::spawn(async move { groups.approve_request(&by, &gid, &rid).await });
    let request_read = gated.held().await;
    patch(&env, &olive, &g, json!({"joinPolicy": "invite"})).await;
    gated.hold(None);
    drop(request_read);
    let err = done(approving).await.unwrap_err();
    assert!(matches!(err, GroupError::Conflict(_)), "{err:?}");
    assert_eq!(pending_requests(&env, &olive, &g).await, json!([r]));
}

/// What ends an invite while it is being redeemed.
#[derive(Debug, Clone, Copy)]
enum Ending {
    RoleDropped,
    Revoked,
    Expired,
}

#[tokio::test]
async fn an_invite_that_ends_during_its_redemption_admits_no_one() {
    for ending in [Ending::RoleDropped, Ending::Revoked, Ending::Expired] {
        // Before the first re-check, then between it and the last.
        for (at, announcements) in [(CREATE, 0), (ACTIVATE, 2)] {
            let case = format!("{ending:?} at {at}");
            let env = env_with_remotes(&[]).await;
            let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
            let g = group(&env, &olive, "private", "invite").await;
            let terms =
                json!({"role": "editor", "maxUses": 1, "expiresAt": "2026-01-01T13:00:00Z"});
            let inv = create_invite(&env, &olive, &g, terms).await;
            let mut gated = Gated::new(&env, at).await;
            let mut changes = gated.groups.subscribe_changes();
            let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
            let redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
            let held = gated.held().await;
            match ending {
                Ending::RoleDropped => patch(&env, &olive, &g, json!({"roles": []})).await,
                Ending::Revoked => {
                    let path = format!("/api/groups/{g}/invites/{}", id(&inv));
                    let (s, b) = call(&env, Some(&olive), "DELETE", &path, None).await;
                    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
                }
                Ending::Expired => common::admin::advance(&env, 2 * 3600),
            }
            gated.hold(None);
            drop(held);
            let err = done(redeeming).await.unwrap_err();
            match ending {
                Ending::RoleDropped => {
                    assert!(matches!(err, GroupError::Forbidden(_)), "{case}: {err:?}")
                }
                Ending::Revoked | Ending::Expired => {
                    assert!(matches!(err, GroupError::NotFound(_)), "{case}: {err:?}")
                }
            }
            assert_eq!(announced(&mut changes), announcements, "{case}");
            assert_eq!(rows_of_group(&env, "Membership", &g).await, 0, "{case}");
            assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 0, "{case}");
        }
    }
}

/// The last use of an invite is not counted against its own redemption by
/// the checks around the join's write.
#[tokio::test]
async fn the_last_use_of_an_invite_admits_its_redeemer() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    let (s, b) = redeem(&env, Some(&bob), &token(&inv)).await;
    assert_eq!((s, &b["role"]), (StatusCode::OK, &json!("editor")), "{b}");
}

/// A redemption by someone who joined by another path before its row was
/// written admits no one, and so uses nothing.
#[tokio::test]
async fn a_redemption_overtaken_by_another_join_gives_its_slot_back() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let carol = local(&env, "carol").await;
    let g = group(&env, &olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    let mut gated = Gated::new(&env, CREATE).await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let create = gated.held().await;
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 1);
    join(&env, &g, &bob, "member").await;
    gated.hold(None);
    drop(create);
    let redeemed = done(redeeming).await.unwrap();
    assert!(!redeemed.joined);
    assert_eq!(redeemed.response.role, "member");
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 0);
    let (s, b) = redeem(&env, Some(&carol), &token(&inv)).await;
    assert_eq!((s, &b["role"]), (StatusCode::OK, &json!("editor")), "{b}");
}

#[tokio::test]
async fn a_redemption_that_could_not_be_taken_back_keeps_its_slot() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let carol = local(&env, "carol").await;
    let g = group(&env, &olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    let mut gated = Gated::new(&env, ACTIVATE).await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let mut redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let activation = gated.held().await;
    patch(&env, &olive, &g, json!({"roles": []})).await;
    // The final check refuses, and the take-back's write never arrives.
    gated.hold(Some("leaving"));
    drop(activation);
    let mut cut = 0;
    let redeemed = loop {
        tokio::select! {
            redeemed = &mut redeeming => break redeemed.unwrap(),
            take_back = gated.held() => {
                take_back.cut();
                cut += 1;
            }
        }
    };
    assert!(redeemed.is_err(), "{redeemed:?}");
    assert!(cut > 0, "the join was never taken back");
    // Bob may be in (here he is), so his use stays taken: the invite
    // admits no second person.
    let store = &env.state.groups.store;
    assert!(store.member(&g, &bob.id()).await.unwrap().is_some());
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 1);
    let (s, b) = redeem(&env, Some(&carol), &token(&inv)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
}

/// The activation never arrives, so the take-back finds the pending row:
/// with it deleted bob is surely out, and his use is given back. (Only
/// activations are cut: the take-back's write of a status gets through.)
#[tokio::test]
async fn a_redemption_never_activated_gives_its_slot_back() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let carol = local(&env, "carol").await;
    let g = group(&env, &olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    let mut gated = Gated::new(&env, ".update({ status: \"active\"").await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let mut redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let mut cut = 0;
    let redeemed = loop {
        tokio::select! {
            redeemed = &mut redeeming => break redeemed.unwrap(),
            activation = gated.held() => {
                activation.cut();
                cut += 1;
            }
        }
    };
    assert!(redeemed.is_err(), "{redeemed:?}");
    assert!(cut > 0, "no activation was cut");
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 0);
    assert_eq!(rows_of_group(&env, "Membership", &g).await, 0);
    let (s, b) = redeem(&env, Some(&carol), &token(&inv)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

/// The state a redemption of a `maxUses: 1` invite by bob is in once held
/// at the last check of what admits it, past its activation.
async fn held_at_the_final_check(
    env: &Env,
    olive: &Party,
    bob: &Party,
) -> (String, String, Gated, Held, Redeeming) {
    let g = group(env, olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(env, olive, &g, terms).await;
    let mut gated = Gated::new(env, ACTIVATE).await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let activation = gated.held().await;
    gated.hold(Some(GROUP_READ));
    drop(activation);
    let read = gated.held().await;
    (g, token(&inv), gated, read, redeeming)
}

type Redeeming = tokio::task::JoinHandle<Result<Redeemed, GroupError>>;

/// Bob became the owner and handed the group on before his redemption was
/// settled: its final check refuses, but he is a member by his use of the
/// invite, which stays spent.
#[tokio::test]
async fn a_redeemer_who_owned_the_group_meanwhile_keeps_their_slot() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let carol = local(&env, "carol").await;
    let (g, t, gated, read, redeeming) = held_at_the_final_check(&env, &olive, &bob).await;
    let (s, b) = set_role(&env, &olive, &g, "bob", "owner").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = set_role(&env, &bob, &g, "olive", "owner").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    patch(&env, &olive, &g, json!({"roles": []})).await;
    gated.hold(None);
    drop(read);
    let err = done(redeeming).await.unwrap_err();
    assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
    let store = &env.state.groups.store;
    assert!(store.member(&g, &bob.id()).await.unwrap().is_some());
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 1);
    let (s, b) = redeem(&env, Some(&carol), &t).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
}

/// A kick that holds the row `leaving` for a moment does not turn the
/// join's own refusal into a conflict; one that never lets go does, in
/// bounded time.
#[tokio::test]
async fn a_join_taken_back_during_a_kick_waits_for_it() {
    for finishes in [true, false] {
        let env = env_with_remotes(&[]).await;
        let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
        let (g, _, gated, read, redeeming) = held_at_the_final_check(&env, &olive, &bob).await;
        patch(&env, &olive, &g, json!({"roles": []})).await;
        let mut kicking = Gated::new(&env, ".delete()").await;
        let (groups, by, gid, who) = (kicking.groups.clone(), olive.id(), g.clone(), bob.id());
        let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
        // The row is `leaving` now.
        let delete = kicking.held().await;
        gated.hold(None);
        drop(read);
        let held = if finishes {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(delete);
            done(kick).await.unwrap();
            None
        } else {
            Some(delete)
        };
        let err = done(redeeming).await.unwrap_err();
        let refused = matches!(err, GroupError::Forbidden(_));
        let conflict = matches!(err, GroupError::Conflict(_));
        assert_eq!((refused, conflict), (finishes, !finishes), "{err:?}");
        drop(held);
    }
}

/// The client goes away mid-redemption: a use that admits no one is given
/// back all the same, and [`Groups::flush`] waits for that.
#[tokio::test]
async fn a_redemption_dropped_midway_gives_its_slot_back() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "private", "invite").await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    let mut gated = Gated::new(&env, CREATE).await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let create = gated.held().await;
    redeeming.abort();
    assert!(redeeming.await.unwrap_err().is_cancelled());
    assert_eq!(gated.groups.unfinished(), 1);
    patch(&env, &olive, &g, json!({"roles": []})).await;
    gated.hold(None);
    drop(create);
    gated.groups.flush().await;
    assert_eq!(rows_of_group(&env, "GroupInviteUse", &g).await, 0);
}

/// And one that does admit is counted.
#[tokio::test]
async fn a_redemption_dropped_midway_is_counted() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "private", "invite").await;
    let inv = create_invite(&env, &olive, &g, json!({})).await;
    let mut gated = Gated::new(&env, ACTIVATE).await;
    let (groups, who, t) = (gated.groups.clone(), bob.id(), token(&inv));
    let redeeming = tokio::spawn(async move { groups.redeem_invite(&who, &t).await });
    let activation = gated.held().await;
    redeeming.abort();
    assert!(redeeming.await.unwrap_err().is_cancelled());
    gated.hold(None);
    drop(activation);
    gated.groups.flush().await;
    assert_eq!(uses(&env, &olive, &g, &id(&inv)).await, 1);
}

/// A shutdown waits for a join whose request is gone, so it is announced.
#[tokio::test]
async fn a_flush_waits_until_a_join_is_announced() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    let mut gated = Gated::new(&env, ACTIVATE).await;
    let mut changes = gated.groups.subscribe_changes();
    let (groups, who, gid) = (gated.groups.clone(), bob.id(), g.clone());
    let joining = tokio::spawn(async move { groups.join(&who, &gid, b"").await });
    let activation = gated.held().await;
    joining.abort();
    assert!(joining.await.unwrap_err().is_cancelled());
    let groups = gated.groups.clone();
    let mut flushing = tokio::spawn(async move { groups.flush().await });
    let early = tokio::time::timeout(Duration::from_millis(100), &mut flushing).await;
    assert!(early.is_err(), "flushed with a join unsettled");
    gated.hold(None);
    drop(activation);
    done(flushing).await;
    assert!(announced(&mut changes) > 0);
}

/// A join whose row was removed and replaced by another join's while it was
/// being recorded: whether it goes on to be refused or to be activated, the
/// other join's row, pending or active, is not its to touch.
#[tokio::test]
async fn a_join_touches_no_row_but_its_own() {
    for refused in [true, false] {
        for active in [true, false] {
            let case = format!("refused: {refused}, active: {active}");
            let env = env_with_remotes(&[]).await;
            let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
            let g = group(&env, &olive, "group", "open").await;
            let mut gated = Gated::new(&env, CREATE).await;
            let mut changes = gated.groups.subscribe_changes();
            let (groups, who, gid) = (gated.groups.clone(), bob.id(), g.clone());
            let joining = tokio::spawn(async move { groups.join(&who, &gid, b"").await });
            let create = gated.held().await;
            // Held again at the first read after the row was written.
            gated.hold(Some(GROUP_READ));
            drop(create);
            let read = gated.held().await;
            let store = &env.state.groups.store;
            let row = store.member_row(&g, &bob.id()).await.unwrap();
            assert!(row.is_some_and(|r| !r.active), "{case}");

            env.state.groups.remove_member(&g, &bob.id()).await.unwrap();
            if active {
                join(&env, &g, &bob, "editor").await;
            } else {
                let now = SIGNED_AT.unix_timestamp();
                assert!(
                    write_row(&env, &g, &bob.id(), "editor", now).await,
                    "{case}"
                );
            }
            let other = store.member_row(&g, &bob.id()).await.unwrap();
            if refused {
                patch(&env, &olive, &g, json!({"joinPolicy": "invite"})).await;
            }
            gated.hold(None);
            drop(read);
            let err = done(joining).await.unwrap_err();
            if refused {
                assert!(matches!(err, GroupError::Forbidden(_)), "{case}: {err:?}");
            } else {
                assert!(matches!(err, GroupError::Conflict(_)), "{case}: {err:?}");
            }
            assert_eq!(announced(&mut changes), 0, "{case}");
            assert!(other.is_some(), "{case}");
            assert_eq!(
                store.member_row(&g, &bob.id()).await.unwrap(),
                other,
                "{case}"
            );
        }
    }
}

/// The same once the join is active: taken back after its own row was
/// replaced, it leaves the other join's membership.
#[tokio::test]
async fn a_join_taken_back_late_leaves_another_joins_membership() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = group(&env, &olive, "group", "open").await;
    let mut gated = Gated::new(&env, ACTIVATE).await;
    let (groups, who, gid) = (gated.groups.clone(), bob.id(), g.clone());
    let joining = tokio::spawn(async move { groups.join(&who, &gid, b"").await });
    let activation = gated.held().await;
    // The first read of the group after the activation: the final check.
    gated.hold(Some(GROUP_READ));
    drop(activation);
    // `membership_count` reads the groups they own first; either read is
    // past the activation.
    let read = gated.held().await;
    let groups = &env.state.groups;
    let mine = groups.store.member(&g, &bob.id()).await.unwrap();
    assert!(mine.is_some());
    groups.remove_member(&g, &bob.id()).await.unwrap();
    join(&env, &g, &bob, "editor").await;
    patch(&env, &olive, &g, json!({"joinPolicy": "invite"})).await;
    gated.hold(None);
    drop(read);
    let err = done(joining).await.unwrap_err();
    assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
    let member = groups.store.member(&g, &bob.id()).await.unwrap();
    assert_eq!(member.map(|m| m.role).as_deref(), Some("editor"));
}

/// The row a join wrote can outlive its actor's ownership of the group (a
/// second transfer attempt marks it after the first committed, so the first
/// leaves it), and becomes their membership when they hand the group on:
/// the join, refused only then, no longer takes it back.
#[tokio::test]
async fn a_join_taken_back_late_leaves_a_former_owners_membership() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let carol = local(&env, "carol").await;
    let g = group(&env, &olive, "group", "open").await;
    join(&env, &g, &carol, "member").await;
    let mut gated = Gated::new(&env, ACTIVATE).await;
    let (groups, who, gid) = (gated.groups.clone(), bob.id(), g.clone());
    let joining = tokio::spawn(async move { groups.join(&who, &gid, b"").await });
    let activation = gated.held().await;
    // Past the activation, as above.
    gated.hold(Some(GROUP_READ));
    drop(activation);
    let read = gated.held().await;

    // Olive hands the group to bob, by hand: marked, committed, and marked
    // again by another attempt of hers before the first is finished.
    let store = &env.state.groups.store;
    let now = SIGNED_AT.unix_timestamp();
    let marked = store.mark_transfer(&g, &bob.id(), "xfr_first").await;
    let marked = marked.unwrap().expect("bob's join is active");
    let before = store.group(&g).await.unwrap().unwrap();
    write_active_row(&env, &g, &olive.id(), "admin", now).await;
    let handover = Handover {
        to: &bob.id(),
        display_name: None,
        joined_at: timefmt::unix(&marked.joined_at).unwrap(),
        transfer_id: "xfr_first",
    };
    let handed = store.transfer_owner(&before, &handover, now).await;
    assert!(handed.unwrap().is_some());
    let again = store.mark_transfer(&g, &bob.id(), "xfr_second").await;
    assert!(again.unwrap().is_some());

    // Bob hands it on to carol, who closes it to open joins.
    let (s, b) = set_role(&env, &bob, &g, "carol", "owner").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    patch(&env, &carol, &g, json!({"joinPolicy": "invite"})).await;
    gated.hold(None);
    drop(read);
    let err = done(joining).await.unwrap_err();
    assert!(matches!(err, GroupError::Forbidden(_)), "{err:?}");
    let member = store.member(&g, &bob.id()).await.unwrap();
    assert_eq!(member.map(|m| m.role).as_deref(), Some("admin"));
}
