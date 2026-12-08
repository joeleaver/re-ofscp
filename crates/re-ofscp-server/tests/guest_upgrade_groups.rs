//! Guest claim and merge (§4.8.1) moving group records through the groups'
//! own versioned writes (docs/decisions/0020 "One writer each"; 0032) on
//! a real rhypedb-server: a guest owner's group handed to the target as
//! the next revision, the target's row kept dormant and `member.updated`
//! sent for it; an old release's unfinished transfer from the guest
//! settled first; a marked guest row fencing its group before it moves; an
//! unversioned one stamped first; and a write that keeps missing ending
//! the run after `MISSES` (32) misses, to be resumed later.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::groups::{Env, join, request};
use common::harness::{SIGNED_AT, send};
use common::legacy;
use common::members::{nickname, roster};
use common::proxy::{Proxy, provider_through};
use common::upgrade::{PASSWORD, account, account_invite, claim, merge, setup};
use futures_util::future::BoxFuture;
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::{Groups, MemberEvents};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades};
use re_ofscp_types::wire::Member;
use serde::Deserialize;
use serde_json::{Value, json};

/// Records every `member.updated`: `(group, member, role)`.
#[derive(Default)]
struct Recorded(Mutex<Vec<(String, String, String)>>);

impl MemberEvents for Recorded {
    fn member_updated<'a>(
        &'a self,
        _groups: &'a Groups,
        group_id: &'a str,
        member: &'a Member,
    ) -> BoxFuture<'a, ()> {
        let role = serde_json::to_value(member).unwrap()["role"]
            .as_str()
            .unwrap()
            .to_owned();
        self.0
            .lock()
            .unwrap()
            .push((group_id.to_owned(), member.user.to_string(), role));
        Box::pin(async {})
    }
}

#[derive(Deserialize)]
struct GroupRow {
    owner: String,
    revision: i64,
    #[serde(default)]
    owner_display_name: Option<String>,
    #[serde(default)]
    transfer_from: Option<String>,
}

async fn group_row(env: &Env, g: &str) -> GroupRow {
    let q = Ql::new("Group.filter(.group_id == ").str(g).raw(")");
    let rows = env.state.db.fetch::<GroupRow>(&q).await.unwrap();
    rows.into_iter().next().unwrap().data
}

/// The raw membership row of `actor` in `g`, if any.
async fn member_row(env: &Env, g: &str, actor: &str) -> Option<Value> {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&format!("{g} {actor}"))
        .raw(")");
    let rows = env.state.db.fetch::<Value>(&q).await.unwrap();
    rows.into_iter().next().map(|r| r.data)
}

/// Set `actor`'s row of `g` to carry `version` (`None`: the old release's
/// unversioned row).
async fn seed_version(env: &Env, g: &str, actor: &str, version: Option<&str>) {
    let q = Ql::new("Membership.filter(.key == ")
        .str(&format!("{g} {actor}"))
        .raw(").update({ transfer_id: ");
    let q = match version {
        Some(v) => q.str(v),
        None => q.raw("null"),
    };
    env.state.db.execute(&q.raw(" })")).await.unwrap();
}

#[tokio::test]
async fn a_merge_hands_a_guest_owners_group_to_the_target_as_its_next_revision() {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let body = json!({"displayNameOverride": "Bobby"});
    let (s, b) = nickname(&env, &bob, &chan.g, "bob", body).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // Data that says the guest owns the group: the fold must still hand
    // it on.
    make_guest_owner(&env, &chan.g, &guest.actor).await;
    let before = group_row(&env, &chan.g).await.revision;
    let events = Arc::new(Recorded::default());
    env.state.groups.on_member_events(events.clone());

    let (s, r) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{r}");

    let group = group_row(&env, &chan.g).await;
    assert_eq!(group.owner, "bob@providera.com");
    assert_eq!(group.owner_display_name.as_deref(), Some("Bobby"));
    // Marked, handed over: the revision moved (the guest's row, which a
    // merge into the owner drops, was unmarked and fenced nothing).
    assert_eq!(group.revision, before + 1);
    // bob's row stays, dormant, under the version the handover marked it
    // with; the guest's is gone.
    let bobs = member_row(&env, &chan.g, "bob@providera.com")
        .await
        .unwrap();
    assert!(
        bobs["transfer_id"].as_str().unwrap().starts_with("m:"),
        "{bobs}"
    );
    assert!(member_row(&env, &chan.g, &guest.actor).await.is_none());
    assert_eq!(
        roster(&env, &bob, &chan.g).await,
        [("bob@providera.com".to_owned(), "owner".to_owned())]
    );
    assert_eq!(
        *events.0.lock().unwrap(),
        [(
            chan.g.clone(),
            "bob@providera.com".to_owned(),
            "owner".to_owned()
        )]
    );
}

/// Make the guest the owner of `g`, as data might say (none can be here,
/// decision 0031).
async fn make_guest_owner(env: &Env, g: &str, guest: &str) {
    let q = Ql::new("Group.filter(.group_id == ")
        .str(g)
        .raw(").update({ owner: ")
        .actor(guest)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn an_unfinished_transfer_from_the_guest_is_settled_not_re_keyed() {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    // The guest owned the group, and the old release committed its
    // transfer to bob but never finished it.
    make_guest_owner(&env, &chan.g, &guest.actor).await;
    let store = &env.state.groups.store;
    let group = store.group(&chan.g).await.unwrap().unwrap();
    let joined = legacy::mark(&env, &chan.g, &bob.id(), "xfr_old").await;
    legacy::set_nickname(&env, &chan.g, &bob.id(), Some("Bobby")).await;
    let now = SIGNED_AT.unix_timestamp();
    let committed = legacy::commit(&env, &group, &bob.id(), joined, "xfr_old", now)
        .await
        .unwrap();
    assert_eq!(committed.owner, bob.id());

    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, r) = claim(&env, &guest, body).await;
    assert_eq!(s, StatusCode::OK, "{r}");

    // Settled: `transfer_from` cleared rather than re-keyed to ada, the
    // nickname bob set on the row it marked carried to the owner, and the
    // revision moved once (the guest's unmarked row fenced nothing).
    let after = group_row(&env, &chan.g).await;
    assert_eq!(after.owner, "bob@providera.com");
    assert_eq!(after.transfer_from, None);
    assert_eq!(after.owner_display_name.as_deref(), Some("Bobby"));
    assert_eq!(after.revision, committed.revision + 1);
}

#[tokio::test]
async fn a_row_move_that_keeps_missing_ends_the_run_after_32_misses() {
    let (env, alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let proxy = Proxy::new(&env.state.config.rhypedb_addr).await;
    let (_state, app) = provider_through(&env, &proxy).await;
    // Every re-key of the guest's row loses its race (its write sets the
    // row's key; nothing else the merge sends does).
    proxy.contend_always(", key: ");

    let body = json!({"handle": "bob", "password": PASSWORD});
    let req = request(Some(&guest), "POST", "/api/me/merge", Some(&body));
    let (s, r, _, _) = send(&app, req).await;
    assert!(s.is_server_error(), "{s} {r}");
    // One re-key per round, each a fresh statement: the 32nd miss ended
    // the run, and the row is still the guest's.
    assert_eq!(proxy.statements_refused(), 32);
    assert!(member_row(&env, &chan.g, &guest.actor).await.is_some());

    // Resumed by the sweeper once the races stop: the row moves.
    proxy.stop_contending();
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    Upgrades::resume_stale(&env.state, later).await.unwrap();
    assert!(member_row(&env, &chan.g, &guest.actor).await.is_none());
    let members = roster(&env, &alice, &chan.g).await;
    assert!(
        members.contains(&("bob@providera.com".to_owned(), "guest".to_owned())),
        "{members:?}"
    );
}

#[tokio::test]
async fn a_marked_guest_row_fences_its_group_before_it_moves() {
    let (env, alice, chan, guest) = setup().await;
    seed_version(&env, &chan.g, &guest.actor, Some("m:seeded")).await;
    let before = group_row(&env, &chan.g).await.revision;

    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, r) = claim(&env, &guest, body).await;
    assert_eq!(s, StatusCode::OK, "{r}");

    // The fence moved the revision; the row moved under a fresh, unmarked
    // version, keeping the guest's role.
    assert_eq!(group_row(&env, &chan.g).await.revision, before + 1);
    let row = member_row(&env, &chan.g, "ada@providera.com")
        .await
        .unwrap();
    assert!(
        row["transfer_id"].as_str().unwrap().starts_with("u:"),
        "{row}"
    );
    assert!(member_row(&env, &chan.g, &guest.actor).await.is_none());
    let members = roster(&env, &alice, &chan.g).await;
    assert!(
        members.contains(&("ada@providera.com".to_owned(), "guest".to_owned())),
        "{members:?}"
    );
}

#[tokio::test]
async fn an_unversioned_guest_row_is_stamped_then_moved() {
    let (env, alice, chan, guest) = setup().await;
    seed_version(&env, &chan.g, &guest.actor, None).await;
    let before = group_row(&env, &chan.g).await.revision;

    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, r) = claim(&env, &guest, body).await;
    assert_eq!(s, StatusCode::OK, "{r}");

    // A stamp marks, so the move fenced the group once.
    assert_eq!(group_row(&env, &chan.g).await.revision, before + 1);
    let row = member_row(&env, &chan.g, "ada@providera.com")
        .await
        .unwrap();
    assert!(
        row["transfer_id"].as_str().unwrap().starts_with("u:"),
        "{row}"
    );
    let members = roster(&env, &alice, &chan.g).await;
    assert!(
        members.contains(&("ada@providera.com".to_owned(), "guest".to_owned())),
        "{members:?}"
    );
}
