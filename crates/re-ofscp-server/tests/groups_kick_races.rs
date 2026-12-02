//! A kick interleaved, statement by statement, with changes of the row it
//! was judged against (docs/decisions/0020, "W"): it writes only the row
//! version it judged, judges again whatever replaced it, and never ends the
//! owner's row, a pending one, or one another removal ended.

mod common;

use common::gated::{Gated, Held};
use common::groups::{Env, Party, env_with_remotes, join, local};
use common::harness::SIGNED_AT;
use common::joins::{GROUP_READ, done, group, patch};
use common::members::{activate_row, delete_row, write_row};
use re_ofscp_server::groups::ops::GroupError;
use serde_json::json;

/// A kick's one write (W4), ending the row it judged: held, the kick has
/// judged and written nothing.
const LEAVE: &str = ", status: \"leaving\"";
/// A read of one actor's row.
const ONE_ROW: &str = "Membership.filter(.key == ";
/// The delete of a row a removal ended (W5).
const CLEAR: &str = "\"leaving\").delete()";
/// How many writes one kick sends before it gives up (`ROUNDS`, 8, in
/// `groups/removal.rs`; design section 5a.2): each miss spends a round.
const WRITES: usize = 9;

type Kick = tokio::task::JoinHandle<Result<(), GroupError>>;

/// A group of olive's where `editor`s moderate and rank below `admin`s, with
/// mia an editor and bob a member.
struct Scene {
    env: Env,
    olive: Party,
    mia: Party,
    bob: Party,
    g: String,
}

impl Scene {
    async fn new() -> Self {
        let env = env_with_remotes(&[]).await;
        let (olive, mia) = (local(&env, "olive").await, local(&env, "mia").await);
        let bob = local(&env, "bob").await;
        let g = group(&env, &olive, "private", "invite").await;
        patch(&env, &olive, &g, json!({ "permissions": permissions() })).await;
        join(&env, &g, &mia, "editor").await;
        join(&env, &g, &bob, "member").await;
        Self {
            env,
            olive,
            mia,
            bob,
            g,
        }
    }

    /// Mia's kick of bob, held at `needle`.
    async fn kick(&self, needle: &'static str) -> (Gated, Held, Kick) {
        let mut gated = Gated::new(&self.env, needle).await;
        let (groups, by, gid, who) = (
            gated.groups.clone(),
            self.mia.id(),
            self.g.clone(),
            self.bob.id(),
        );
        let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
        let held = gated.held().await;
        (gated, held, kick)
    }

    /// Mia's kick of bob, held at its read of bob's row (W2): it has read
    /// the group and placed mia, and judged nothing.
    async fn kick_at_the_row(&self) -> (Gated, Held, Kick) {
        let (mut gated, mut held, kick) = self.kick(ONE_ROW).await;
        let key = format!("{} {}", self.g, self.bob.actor);
        while !held.text().contains(&key) {
            drop(held);
            held = gated.held().await;
        }
        (gated, held, kick)
    }

    /// Olive's kick of bob, run to its end; with `leftover`, its delete of
    /// the row it ended (W5) never arrives, so the row stays `leaving`.
    async fn removed_by_olive(&self, leftover: bool) {
        let mut gated = Gated::new(&self.env, CLEAR).await;
        let (groups, by, gid, who) = (
            gated.groups.clone(),
            self.olive.id(),
            self.g.clone(),
            self.bob.id(),
        );
        let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
        let clear = gated.held().await;
        gated.hold(None);
        if leftover {
            clear.cut();
        } else {
            drop(clear);
        }
        done(kick).await.unwrap();
    }

    /// Give `who` a role as the owner does.
    async fn set_role(&self, who: &Party, role: &str) {
        let groups = &self.env.state.groups;
        let (by, who) = (self.olive.id(), who.id());
        let set = groups.change_role(&by, &self.g, &who, Ok(role)).await;
        set.unwrap();
    }

    async fn hand_over(&self, from: &Party, to: &Party) {
        let groups = &self.env.state.groups;
        let (by, to) = (from.id(), to.id());
        let handed = groups.change_role(&by, &self.g, &to, Ok("owner")).await;
        handed.unwrap();
    }

    /// Bob's row: its role, and whether it is active.
    async fn row(&self) -> Option<(String, bool)> {
        let store = &self.env.state.groups.store;
        let row = store.member_row(&self.g, &self.bob.id()).await.unwrap();
        row.map(|r| (r.role, r.active))
    }

    async fn assert_row(&self, role: &str, active: bool) {
        assert_eq!(self.row().await, Some((role.to_owned(), active)));
    }

    async fn assert_out(&self) {
        assert_eq!(self.row().await, None);
    }
}

/// `editor`s moderate; only `admin`s hold everything.
fn permissions() -> serde_json::Value {
    json!({
        "manage": ["admin"],
        "moderate": ["admin", "editor"],
        "post": ["admin", "editor", "member"],
    })
}

/// Let `held` and everything after it through.
fn resume(gated: &Gated, held: Held) {
    gated.hold(None);
    drop(held);
}

fn forbidden(outcome: Result<(), GroupError>) -> &'static str {
    match outcome {
        Err(GroupError::Forbidden(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn assert_conflict(outcome: &Result<(), GroupError>) {
    assert!(
        matches!(outcome, Err(GroupError::Conflict(_))),
        "{outcome:?}"
    );
}

/// Bob, judged as a member, has the `admin` row of an owner who handed the
/// group back by the time of the write: mia may not remove him.
#[tokio::test]
async fn a_kick_ends_no_row_a_hand_back_left() {
    let s = Scene::new().await;
    let (gated, leave, kick) = s.kick(LEAVE).await;
    s.hand_over(&s.olive, &s.bob).await;
    s.hand_over(&s.bob, &s.olive).await;
    resume(&gated, leave);
    let why = forbidden(done(kick).await);
    assert!(why.contains("that member holds a permission"), "{why}");
    s.assert_row("admin", true).await;
}

/// The group was read while olive owned it, and bob's row only once he was
/// handed it: the row he keeps, dormant, is not ended, and neither is the
/// `admin` row he holds once he hands it back. The mark the transfer left
/// on it makes the kick read the group again before it writes.
#[tokio::test]
async fn a_kick_that_read_the_group_before_a_hand_over_ends_nothing() {
    for back in [false, true] {
        let s = Scene::new().await;
        let (gated, read, kick) = s.kick_at_the_row().await;
        s.hand_over(&s.olive, &s.bob).await;
        if back {
            s.hand_over(&s.bob, &s.olive).await;
        }
        resume(&gated, read);
        let why = forbidden(done(kick).await);
        if back {
            assert!(why.contains("that member holds a permission"), "{why}");
            s.assert_row("admin", true).await;
        } else {
            assert_eq!(why, "the owner cannot be removed");
            s.assert_row("member", true).await;
            let store = &s.env.state.groups.store;
            let owner = store.group(&s.g).await.unwrap().unwrap().owner;
            assert_eq!(owner, s.bob.id());
        }
    }
}

/// And when bob is simply promoted meanwhile.
#[tokio::test]
async fn a_kick_ends_no_row_promoted_meanwhile() {
    let s = Scene::new().await;
    let (gated, leave, kick) = s.kick(LEAVE).await;
    s.set_role(&s.bob, "admin").await;
    resume(&gated, leave);
    forbidden(done(kick).await);
    s.assert_row("admin", true).await;
}

/// A change to a role mia still outranks is judged, and the kick succeeds.
#[tokio::test]
async fn a_kick_judged_again_may_still_succeed() {
    let s = Scene::new().await;
    let (mut gated, leave, kick) = s.kick(LEAVE).await;
    s.set_role(&s.bob, "editor").await;
    drop(leave);
    let again = gated.held().await;
    s.assert_row("editor", true).await;
    resume(&gated, again);
    done(kick).await.unwrap();
    s.assert_out().await;
}

/// A row whose role is different each time the kick comes to write it is a
/// conflict once the kick has spent its rounds, and is left as it is.
#[tokio::test]
async fn a_kick_whose_target_keeps_changing_role_is_a_conflict() {
    let s = Scene::new().await;
    let (mut gated, mut leave, kick) = s.kick(LEAVE).await;
    for write in 1..=WRITES {
        let role = ["member", "editor"][write % 2];
        s.set_role(&s.bob, role).await;
        if write == WRITES {
            gated.hold(None);
        }
        drop(leave);
        if write == WRITES {
            break;
        }
        leave = gated.held().await;
    }
    let outcome = done(kick).await;
    assert_conflict(&outcome);
    s.assert_row("editor", true).await;
}

/// Mia was demoted too: her standing is read again with the rest.
#[tokio::test]
async fn a_kick_judged_again_reads_the_kickers_standing() {
    let s = Scene::new().await;
    let (gated, leave, kick) = s.kick(LEAVE).await;
    s.set_role(&s.mia, "member").await;
    s.set_role(&s.bob, "editor").await;
    resume(&gated, leave);
    let why = forbidden(done(kick).await);
    assert!(why.contains("may not remove members"), "{why}");
    s.assert_row("editor", true).await;
}

/// So is the policy: editors no longer moderate.
#[tokio::test]
async fn a_kick_judged_again_reads_the_policy() {
    let s = Scene::new().await;
    let (gated, leave, kick) = s.kick(LEAVE).await;
    let mut perms = permissions();
    perms["moderate"] = json!(["admin"]);
    patch(&s.env, &s.olive, &s.g, json!({ "permissions": perms })).await;
    s.set_role(&s.bob, "editor").await;
    resume(&gated, leave);
    forbidden(done(kick).await);
    s.assert_row("editor", true).await;
}

/// And the owner: bob was handed the group after the kick's write missed
/// and before it read the group again.
#[tokio::test]
async fn a_kick_judged_again_never_removes_the_owner() {
    let s = Scene::new().await;
    let (mut gated, leave, kick) = s.kick(LEAVE).await;
    s.set_role(&s.bob, "editor").await;
    gated.hold(Some(GROUP_READ));
    drop(leave);
    let again = gated.held().await;
    s.hand_over(&s.olive, &s.bob).await;
    resume(&gated, again);
    let why = forbidden(done(kick).await);
    assert_eq!(why, "the owner cannot be removed");
    let store = &s.env.state.groups.store;
    assert_eq!(
        store.group(&s.g).await.unwrap().unwrap().owner,
        s.bob.id(),
        "still the owner"
    );
    s.assert_row("editor", true).await;
}

/// Another removal ended bob's row first, whatever his role by then: the
/// kick finds no membership (`404`) and writes nothing. A row that removal
/// left `leaving` is dead: it stays as it is, the sweeper's.
#[tokio::test]
async fn a_kick_of_a_row_another_removal_ended_is_not_found() {
    for leftover in [false, true] {
        let s = Scene::new().await;
        let (gated, leave, kick) = s.kick(LEAVE).await;
        s.set_role(&s.bob, "admin").await;
        s.removed_by_olive(leftover).await;
        resume(&gated, leave);
        let outcome = done(kick).await;
        assert!(
            matches!(outcome, Err(GroupError::NotFound(_))),
            "{outcome:?}"
        );
        if leftover {
            s.assert_row("admin", false).await;
        } else {
            s.assert_out().await;
        }
    }
}

/// A join still being recorded (its row `pending`) is no membership yet,
/// whatever its role: the kick finds none (`404`) and leaves the row to the
/// join.
#[tokio::test]
async fn a_kick_never_ends_a_pending_row() {
    for role in ["member", "admin"] {
        let s = Scene::new().await;
        let (gated, leave, kick) = s.kick(LEAVE).await;
        delete_row(&s.env, &s.g, &s.bob.id()).await;
        let now = SIGNED_AT.unix_timestamp();
        assert!(write_row(&s.env, &s.g, &s.bob.id(), role, now).await);
        resume(&gated, leave);
        let outcome = done(kick).await;
        assert!(
            matches!(outcome, Err(GroupError::NotFound(_))),
            "{role} {outcome:?}"
        );
        s.assert_row(role, false).await;
    }
}

/// Once that join is active its row is judged afresh: one of a role mia
/// outranks is ended, one she does not is left. (The row, written as the
/// old release did, has no version: it is stamped, and so marked, first.)
#[tokio::test]
async fn a_kick_judges_a_row_activated_meanwhile() {
    for (role, ended) in [("member", true), ("admin", false)] {
        let s = Scene::new().await;
        let (gated, leave, kick) = s.kick(LEAVE).await;
        delete_row(&s.env, &s.g, &s.bob.id()).await;
        let now = SIGNED_AT.unix_timestamp();
        assert!(write_row(&s.env, &s.g, &s.bob.id(), role, now).await);
        assert!(activate_row(&s.env, &s.g, &s.bob.id()).await);
        resume(&gated, leave);
        let outcome = done(kick).await;
        if ended {
            outcome.unwrap();
            s.assert_out().await;
        } else {
            forbidden(outcome);
            s.assert_row(role, true).await;
        }
    }
}
