//! Guest claim and merge (§4.8.1) moving group records through the groups'
//! own versioned writes (docs/decisions/0020 "One writer each"; 0032) on
//! a real rhypedb-server: a guest owner's group handed to the target as
//! the next revision, the target's row kept dormant and `member.updated`
//! sent for it; a marked guest row fencing its group before it moves; an
//! unversioned one stamped first.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::groups::{Env, join};
use common::members::{nickname, roster};
use common::upgrade::{PASSWORD, account, account_invite, claim, merge, setup};
use futures_util::future::BoxFuture;
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::{Groups, MemberEvents};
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
    // Data that says the guest owns the group (none can here, decision
    // 0031): the fold must still hand it on.
    let q = Ql::new("Group.filter(.group_id == ")
        .str(&chan.g)
        .raw(").update({ owner: ")
        .str(&guest.actor)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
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
    // bob's row stays, dormant; the guest's is gone.
    assert!(
        member_row(&env, &chan.g, "bob@providera.com")
            .await
            .is_some()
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
