//! A kick interleaved, statement by statement, with changes of the role it
//! was judged against (docs/decisions/0020, *Ending a membership*): it ends
//! only a row of that role, and judges again if the member has another.

mod common;

use std::time::Duration;

use common::gated::{Gated, Held};
use common::groups::{Env, Party, env_with_remotes, join, local};
use common::harness::SIGNED_AT;
use common::joins::{GROUP_READ, done, group, patch};
use common::members::{activate_row, delete_row, write_row};
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::ops::GroupError;
use serde_json::json;

/// The retiring of an active row: held, a kick has judged and written
/// nothing.
const RETIRE: &str = ".status == \"active\").update({ status: \"leaving\"";
/// The retiring of a pending row, and the look for any row.
const RETIRE_PENDING: &str = ".status == \"pending\").update({ status: \"leaving\"";
const LOOK: &str = ".status != \"ended\"";
/// How often a kick judges.
const JUDGEMENTS: usize = 5;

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
    let (gated, retire, kick) = s.kick(RETIRE).await;
    s.hand_over(&s.olive, &s.bob).await;
    s.hand_over(&s.bob, &s.olive).await;
    resume(&gated, retire);
    let why = forbidden(done(kick).await);
    assert!(why.contains("that member holds a permission"), "{why}");
    s.assert_row("admin", true).await;
}

/// The same when that row is written after the kick found none.
#[tokio::test]
async fn a_kick_ends_no_row_a_hand_back_left_after_its_look() {
    let s = Scene::new().await;
    let (mut gated, retire, kick) = s.kick(RETIRE).await;
    s.hand_over(&s.olive, &s.bob).await;
    s.assert_out().await;
    gated.hold(Some(LOOK));
    drop(retire);
    let look = gated.held().await;
    s.hand_over(&s.bob, &s.olive).await;
    resume(&gated, look);
    forbidden(done(kick).await);
    s.assert_row("admin", true).await;
}

/// And when bob is simply promoted meanwhile.
#[tokio::test]
async fn a_kick_ends_no_row_promoted_meanwhile() {
    let s = Scene::new().await;
    let (gated, retire, kick) = s.kick(RETIRE).await;
    s.set_role(&s.bob, "admin").await;
    resume(&gated, retire);
    forbidden(done(kick).await);
    s.assert_row("admin", true).await;
}

/// A change to a role mia still outranks is judged, and the kick succeeds.
#[tokio::test]
async fn a_kick_judged_again_may_still_succeed() {
    let s = Scene::new().await;
    let (mut gated, retire, kick) = s.kick(RETIRE).await;
    s.set_role(&s.bob, "editor").await;
    drop(retire);
    let again = gated.held().await;
    s.assert_row("editor", true).await;
    resume(&gated, again);
    done(kick).await.unwrap();
    s.assert_out().await;
}

/// A row whose role is different each time the kick comes to take it is a
/// conflict after so many judgements.
#[tokio::test]
async fn a_kick_whose_target_keeps_changing_role_is_a_conflict() {
    let s = Scene::new().await;
    let (mut gated, mut retire, kick) = s.kick(RETIRE).await;
    for judgement in 1..=JUDGEMENTS {
        let role = ["member", "editor"][judgement % 2];
        s.set_role(&s.bob, role).await;
        if judgement == JUDGEMENTS {
            gated.hold(None);
        }
        drop(retire);
        if judgement == JUDGEMENTS {
            break;
        }
        retire = gated.held().await;
    }
    let outcome = done(kick).await;
    assert_conflict(&outcome);
    s.assert_row("editor", true).await;
}

/// Mia was demoted too: her standing is read again with the rest.
#[tokio::test]
async fn a_kick_judged_again_reads_the_kickers_standing() {
    let s = Scene::new().await;
    let (gated, retire, kick) = s.kick(RETIRE).await;
    s.set_role(&s.mia, "member").await;
    s.set_role(&s.bob, "editor").await;
    resume(&gated, retire);
    let why = forbidden(done(kick).await);
    assert!(why.contains("may not remove members"), "{why}");
    s.assert_row("editor", true).await;
}

/// So is the policy: editors no longer moderate.
#[tokio::test]
async fn a_kick_judged_again_reads_the_policy() {
    let s = Scene::new().await;
    let (gated, retire, kick) = s.kick(RETIRE).await;
    let mut perms = permissions();
    perms["moderate"] = json!(["admin"]);
    patch(&s.env, &s.olive, &s.g, json!({ "permissions": perms })).await;
    s.set_role(&s.bob, "editor").await;
    resume(&gated, retire);
    forbidden(done(kick).await);
    s.assert_row("editor", true).await;
}

/// And the owner: bob was handed the group between two judgements.
#[tokio::test]
async fn a_kick_judged_again_never_removes_the_owner() {
    let s = Scene::new().await;
    let (mut gated, retire, kick) = s.kick(RETIRE).await;
    s.set_role(&s.bob, "editor").await;
    // Read once when the role is found changed, then by the next judgement.
    gated.hold(Some(GROUP_READ));
    drop(retire);
    let found = gated.held().await;
    drop(found);
    let judged = gated.held().await;
    s.hand_over(&s.olive, &s.bob).await;
    resume(&gated, judged);
    let why = forbidden(done(kick).await);
    assert_eq!(why, "the owner cannot be removed");
    let store = &s.env.state.groups.store;
    assert_eq!(
        store.group(&s.g).await.unwrap().unwrap().owner,
        s.bob.id(),
        "still the owner"
    );
}

/// A row of another role that another removal holds may be put back: it is
/// no proof that bob is out.
#[tokio::test]
async fn a_kick_waits_for_a_held_row_of_another_role() {
    for put_back in [false, true] {
        let s = Scene::new().await;
        let (gated, retire, mut kick) = s.kick(RETIRE).await;
        s.set_role(&s.bob, "admin").await;
        set_status(&s, "leaving").await;
        resume(&gated, retire);
        if put_back {
            let early = tokio::time::timeout(Duration::from_millis(50), &mut kick).await;
            assert!(early.is_err(), "answered while the row may come back");
            set_status(&s, "active").await;
            forbidden(done(kick).await);
        } else {
            let outcome = done(kick).await;
            assert_conflict(&outcome);
        }
        s.assert_row("admin", put_back).await;
    }
}

/// A join of another role still being recorded is not ended unjudged, nor
/// taken for no membership.
#[tokio::test]
async fn a_kick_ends_no_pending_row_of_another_role() {
    for activated in [false, true] {
        let s = Scene::new().await;
        let (mut gated, retire, kick) = s.kick(RETIRE).await;
        delete_row(&s.env, &s.g, &s.bob.id()).await;
        let now = SIGNED_AT.unix_timestamp();
        assert!(write_row(&s.env, &s.g, &s.bob.id(), "admin", now).await);
        gated.hold(Some(RETIRE_PENDING));
        drop(retire);
        let pending = gated.held().await;
        gated.hold(Some(LOOK));
        drop(pending);
        let look = gated.held().await;
        if activated {
            assert!(activate_row(&s.env, &s.g, &s.bob.id()).await);
        }
        resume(&gated, look);
        let outcome = done(kick).await;
        if activated {
            forbidden(outcome);
        } else {
            assert_conflict(&outcome);
        }
        s.assert_row("admin", activated).await;
    }
}

/// A pending row of the role judged is ended as ever.
#[tokio::test]
async fn a_kick_ends_a_pending_row_of_the_role_it_judged() {
    let s = Scene::new().await;
    let (gated, retire, kick) = s.kick(RETIRE).await;
    delete_row(&s.env, &s.g, &s.bob.id()).await;
    let now = SIGNED_AT.unix_timestamp();
    assert!(write_row(&s.env, &s.g, &s.bob.id(), "member", now).await);
    resume(&gated, retire);
    done(kick).await.unwrap();
    s.assert_out().await;
}

async fn set_status(s: &Scene, status: &str) {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&format!("{} {}", s.g, s.bob.actor))
        .raw(").update({ status: ")
        .str(status)
        .raw(" })");
    s.env.state.db.execute(&q).await.unwrap();
}
