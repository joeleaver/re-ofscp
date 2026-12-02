//! What a group change answers and announces when one of its writes has an
//! unknown outcome (docs/decisions/0014, "Outcomes"; 0020, "A write whose
//! outcome is unknown"): its answer lost after it took effect, the write
//! lost on the way, or the write landing after its caller gave up. A
//! membership row's write is proven by reading the row's version again:
//! success if it bears the write's own, else `503` with `Retry-After`. A
//! group write (a handover's commit, the owner's nickname) is never proven:
//! `503`. Each write is sent once, and whoever might be concerned is told.
//! A change whose client hangs up still finishes and announces.

mod common;

use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use common::gated::Gated;
use common::groups::{Env, Party, create_channel, create_group, env_with_remotes, id, join, local};
use common::harness::{SIGNED_AT, send};
use common::members::group_with_policy;
use common::proxy::{Loss, Proxy, provider_through};
use common::ws::{Client, serve};
use re_ofscp_server::AppState;
use re_ofscp_server::groups::ops::GroupError;
use re_ofscp_server::groups::{AccessChange, MAX_EDITS_AT_ONCE};
use serde_json::{Value, json};
use tokio::sync::broadcast;

/// Ending a membership (a kick's or a leave's write, W4).
const RETIRE: &str = ", status: \"leaving\"";
/// Reading one membership row (as a lost write's proof does).
const ONE_ROW: &str = "Membership.filter(.key == ";
/// Writing a member's role (W4; no transfer runs in these tests).
const ROLE: &str = "\", role: \"";
/// Writing a member's nickname.
const NICKNAME: &str = ", display_name_override: ";
/// Handing a group on (T5, the commit).
const OWNER: &str = ", owner: ";
/// Editing a group.
const GROUP_EDIT: &str = ").update({ name: ";
/// Writing the owner's nickname, on the group.
const OWNER_NICKNAME: &str = ", owner_display_name: ";
/// Editing a channel.
const CHANNEL_EDIT: &str = ").update({ tier: ";

/// Alice's open group with one channel, mia an admin and bob a member, and
/// a second provider process over the same database whose link to it is
/// `proxy`.
struct Scene {
    env: Env,
    alice: Party,
    mia: Party,
    bob: Party,
    g: String,
    ch: String,
    proxy: Proxy,
    state: AppState,
    app: Router,
}

impl Scene {
    async fn new() -> Self {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let mia = local(&env, "mia").await;
        let bob = local(&env, "bob").await;
        let body = group_with_policy("group", "open", json!({}));
        let g = id(&create_group(&env, &alice, body).await);
        let channel = json!({"type": "text", "tier": "group"});
        let ch = id(&create_channel(&env, &alice, &g, channel).await);
        join(&env, &g, &mia, "admin").await;
        join(&env, &g, &bob, "member").await;
        let proxy = Proxy::new(&env.state.config.rhypedb_addr).await;
        let (state, app) = provider_through(&env, &proxy).await;
        Self {
            env,
            alice,
            mia,
            bob,
            g,
            ch,
            proxy,
            state,
            app,
        }
    }

    /// `by`'s request to the provider behind the proxy: its status and
    /// `Retry-After`.
    async fn call(
        &self,
        by: &Party,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Option<String>) {
        let req = common::groups::request(Some(by), method, path, body.as_ref());
        let (status, _, _, retry) = send(&self.app, req).await;
        (status, retry)
    }

    async fn kick_bob(&self) -> (StatusCode, Option<String>) {
        let path = format!("/api/groups/{}/members/bob", self.g);
        self.call(&self.alice, "DELETE", &path, None).await
    }

    /// Whether `who` is an active member, as the database now says.
    async fn is_member(&self, who: &Party) -> bool {
        let store = &self.env.state.groups.store;
        store.member(&self.g, &who.id()).await.unwrap().is_some()
    }

    /// `who`'s WebSocket connection to the provider behind the proxy,
    /// subscribed to the channel.
    async fn watching(&self, who: &Party) -> Client {
        let addr = serve(self.app.clone()).await;
        let mut c = Client::connect(addr, "10.0.0.2").await;
        let now = SIGNED_AT.unix_timestamp();
        c.authenticate(&who.actor, &who.key_id, &who.key, now).await;
        c.command("subscribe", json!({"channels": [&self.ch]}))
            .await;
        let ack = c.event().await;
        assert_eq!(ack["type"], "subscribed", "{ack}");
        c
    }

    fn member_change(&self, who: &Party) -> AccessChange {
        AccessChange::Member {
            group_id: self.g.clone(),
            actor: who.id(),
        }
    }
}

const UNAVAILABLE: (StatusCode, Option<&str>) = (StatusCode::SERVICE_UNAVAILABLE, Some("1"));

fn answered(got: &(StatusCode, Option<String>)) -> (StatusCode, Option<&str>) {
    (got.0, got.1.as_deref())
}

/// Every change announced so far.
fn announced(changes: &mut broadcast::Receiver<AccessChange>) -> Vec<AccessChange> {
    std::iter::from_fn(|| changes.try_recv().ok()).collect()
}

#[tokio::test]
async fn a_kick_whose_answer_is_lost_is_proven_by_its_version_and_revokes_access() {
    let s = Scene::new().await;
    let mut bobs = s.watching(&s.bob).await;
    s.proxy.lose(RETIRE, Loss::Answer);
    assert_eq!(
        answered(&s.kick_bob().await),
        (StatusCode::NO_CONTENT, None)
    );
    assert_eq!(s.proxy.copies(RETIRE), 1);
    assert!(!s.is_member(&s.bob).await);
    let e = bobs.next_of("unsubscribed").await;
    assert_eq!(
        e["data"],
        json!({"channels": [&s.ch], "reason": "access_revoked"})
    );
}

#[tokio::test]
async fn a_kick_whose_write_is_lost_is_503_and_changes_nothing() {
    let s = Scene::new().await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(RETIRE, Loss::Request);
    assert_eq!(answered(&s.kick_bob().await), UNAVAILABLE);
    assert_eq!(s.proxy.copies(RETIRE), 0);
    assert!(s.is_member(&s.bob).await);
    // For all the kick knew it landed, so it was told.
    assert!(announced(&mut changes).contains(&s.member_change(&s.bob)));
}

#[tokio::test]
async fn a_kick_whose_write_lands_after_its_answer_is_503_and_sent_once() {
    let s = Scene::new().await;
    s.proxy.lose(RETIRE, Loss::Late);
    assert_eq!(answered(&s.kick_bob().await), UNAVAILABLE);
    assert!(s.is_member(&s.bob).await);
    s.proxy.deliver_late().await;
    assert!(!s.is_member(&s.bob).await);
    assert_eq!(s.proxy.copies(RETIRE), 1);
}

#[tokio::test]
async fn a_role_change_whose_answer_is_lost_is_proven_and_told() {
    let s = Scene::new().await;
    let mut alices = s.watching(&s.alice).await;
    s.proxy.lose(ROLE, Loss::Answer);
    let path = format!("/api/groups/{}/members/bob", s.g);
    let got = s
        .call(&s.mia, "PATCH", &path, Some(json!({"role": "admin"})))
        .await;
    assert_eq!(answered(&got), (StatusCode::OK, None));
    assert_eq!(s.proxy.copies(ROLE), 1);
    // It landed: what is read afterwards is what is sent.
    let e = alices.next_of("member.updated").await;
    assert_eq!(e["data"]["member"]["user"], json!(s.bob.actor));
    assert_eq!(e["data"]["member"]["role"], "admin");
}

#[tokio::test]
async fn a_nickname_whose_answer_is_lost_is_proven_and_told() {
    let s = Scene::new().await;
    let mut mine = s.watching(&s.bob).await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(NICKNAME, Loss::Answer);
    let path = format!("/api/groups/{}/members/bob/display-name", s.g);
    let body = json!({"displayNameOverride": "B"});
    let got = s.call(&s.bob, "PATCH", &path, Some(body)).await;
    assert_eq!(answered(&got), (StatusCode::OK, None));
    assert_eq!(s.proxy.copies(NICKNAME), 1);
    assert!(announced(&mut changes).contains(&s.member_change(&s.bob)));
    let e = mine.next_of("member.updated").await;
    assert_eq!(e["data"]["member"]["displayNameOverride"], "B");
}

#[tokio::test]
async fn a_handover_whose_commit_answer_is_lost_is_503_and_tells_both() {
    let s = Scene::new().await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(OWNER, Loss::Answer);
    let path = format!("/api/groups/{}/members/bob", s.g);
    let got = s
        .call(&s.alice, "PATCH", &path, Some(json!({"role": "owner"})))
        .await;
    assert_eq!(answered(&got), UNAVAILABLE);
    assert_eq!(s.proxy.copies(OWNER), 1);
    let told = announced(&mut changes);
    assert!(told.contains(&s.member_change(&s.alice)), "{told:?}");
    assert!(told.contains(&s.member_change(&s.bob)), "{told:?}");
    let store = &s.env.state.groups.store;
    let group = store.group(&s.g).await.unwrap().unwrap();
    assert_eq!(group.owner, s.bob.id());
    // The commit was the transfer's whole effect: nothing is left to
    // finish, and alice already holds her row as an admin.
    assert!(group.transfer.is_none());
    let alice = store.member(&s.g, &s.alice.id()).await.unwrap().unwrap();
    assert_eq!(alice.role, "admin");
}

#[tokio::test]
async fn an_owners_nickname_whose_answer_is_lost_is_503_and_announced() {
    let s = Scene::new().await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(OWNER_NICKNAME, Loss::Answer);
    let path = format!("/api/groups/{}/members/alice/display-name", s.g);
    let body = json!({"displayNameOverride": "A"});
    let got = s.call(&s.alice, "PATCH", &path, Some(body)).await;
    assert_eq!(answered(&got), UNAVAILABLE);
    assert_eq!(s.proxy.copies(OWNER_NICKNAME), 1);
    assert!(announced(&mut changes).contains(&s.member_change(&s.alice)));
}

#[tokio::test]
async fn a_channel_deletion_whose_answer_is_lost_is_503_and_rechecks_readers() {
    let s = Scene::new().await;
    let mut changes = s.state.groups.subscribe_changes();
    let deleting = format!("\"{}\").delete()", s.g);
    s.proxy.lose(&deleting, Loss::Answer);
    let path = format!("/api/groups/{}/channels/{}", s.g, s.ch);
    let got = s.call(&s.alice, "DELETE", &path, None).await;
    assert_eq!(answered(&got), UNAVAILABLE);
    assert_eq!(s.proxy.copies(&deleting), 1);
    let change = AccessChange::Channel {
        group_id: s.g.clone(),
        channel_id: s.ch.clone(),
    };
    assert!(announced(&mut changes).contains(&change));
    let store = &s.env.state.groups.store;
    assert!(store.channel(&s.g, &s.ch).await.unwrap().is_none());
}

/// A kick whose write landed but whose answer was lost, and whose proof
/// (a read of the row) fails too, cannot tell: `503`, announced once.
#[tokio::test]
async fn a_kick_that_cannot_prove_its_lost_write_is_503_and_announced() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, RETIRE).await;
    let mut changes = gated.groups.subscribe_changes();
    let (groups, by, gid, who) = (gated.groups.clone(), s.alice.id(), s.g.clone(), s.bob.id());
    let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let retire = gated.held().await;
    gated.hold(Some(ONE_ROW));
    retire.lose_answer();
    // A read is tried twice (`Db`); both fail.
    gated.held().await.cut();
    gated.held().await.cut();
    gated.hold(None);
    let outcome = tokio::time::timeout(Duration::from_secs(10), kick).await;
    let outcome = outcome.expect("the kick never ended").unwrap();
    assert!(
        matches!(outcome, Err(GroupError::Unknown(_))),
        "{outcome:?}"
    );
    assert!(!s.is_member(&s.bob).await, "it landed");
    let bobs = s.member_change(&s.bob);
    let told = announced(&mut changes);
    assert_eq!(told.iter().filter(|c| **c == bobs).count(), 1, "{told:?}");
}

#[tokio::test]
async fn a_group_edit_whose_answer_is_lost_is_503_and_rechecks_readers() {
    let s = Scene::new().await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(GROUP_EDIT, Loss::Answer);
    let path = format!("/api/groups/{}", s.g);
    let body = json!({"name": "Renamed"});
    let got = s.call(&s.alice, "PATCH", &path, Some(body)).await;
    assert_eq!(answered(&got), UNAVAILABLE);
    assert_eq!(s.proxy.copies(GROUP_EDIT), 1);
    let group_id = s.g.clone();
    assert!(announced(&mut changes).contains(&AccessChange::Group { group_id }));
    let store = &s.env.state.groups.store;
    assert_eq!(store.group(&s.g).await.unwrap().unwrap().name, "Renamed");
}

#[tokio::test]
async fn a_channel_edit_whose_answer_is_lost_is_503_and_rechecks_readers() {
    let s = Scene::new().await;
    let mut bobs = s.watching(&s.bob).await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(CHANNEL_EDIT, Loss::Answer);
    let path = format!("/api/groups/{}/channels/{}", s.g, s.ch);
    // Admins only: bob, a member, may no longer read it.
    let body = json!({"type": "text", "permissions": {"view": ["admin"]}});
    let got = s.call(&s.alice, "PATCH", &path, Some(body)).await;
    assert_eq!(answered(&got), UNAVAILABLE);
    assert_eq!(s.proxy.copies(CHANNEL_EDIT), 1);
    let change = AccessChange::Channel {
        group_id: s.g.clone(),
        channel_id: s.ch.clone(),
    };
    assert!(announced(&mut changes).contains(&change));
    let e = bobs.next_of("unsubscribed").await;
    assert_eq!(
        e["data"],
        json!({"channels": [&s.ch], "reason": "access_revoked"})
    );
}

#[tokio::test]
async fn a_leave_whose_answer_is_lost_is_proven_and_revokes_access() {
    let s = Scene::new().await;
    let mut bobs = s.watching(&s.bob).await;
    let mut changes = s.state.groups.subscribe_changes();
    s.proxy.lose(RETIRE, Loss::Answer);
    let path = format!("/api/groups/{}/leave", s.g);
    let got = s.call(&s.bob, "POST", &path, None).await;
    assert_eq!(answered(&got), (StatusCode::NO_CONTENT, None));
    assert_eq!(s.proxy.copies(RETIRE), 1);
    assert!(!s.is_member(&s.bob).await);
    assert!(announced(&mut changes).contains(&s.member_change(&s.bob)));
    let e = bobs.next_of("unsubscribed").await;
    assert_eq!(
        e["data"],
        json!({"channels": [&s.ch], "reason": "access_revoked"})
    );
}

#[tokio::test]
async fn a_kick_whose_caller_hangs_up_still_ends_the_membership_and_announces() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, RETIRE).await;
    let mut changes = gated.groups.subscribe_changes();
    let (groups, by, gid, who) = (gated.groups.clone(), s.alice.id(), s.g.clone(), s.bob.id());
    let kick = tokio::spawn(async move { groups.kick(&by, &gid, &who).await });
    let held = gated.held().await;
    // The request goes away while its write is under way.
    kick.abort();
    assert!(kick.await.unwrap_err().is_cancelled());
    gated.hold(None);
    drop(held);
    let finished = tokio::time::timeout(Duration::from_secs(10), gated.groups.flush()).await;
    assert!(finished.is_ok(), "the kick never finished");
    assert!(!s.is_member(&s.bob).await);
    assert!(announced(&mut changes).contains(&s.member_change(&s.bob)));
    assert_eq!(gated.groups.edits_free(), MAX_EDITS_AT_ONCE);
}
