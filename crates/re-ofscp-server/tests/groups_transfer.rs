//! Ownership transfer (spec §5.7, role `owner`) on a real rhypedb-server
//! (docs/decisions/0020, "Ownership transfer"): nobody's `joinedAt` moves
//! (lost-conn/ofscp#35), the owner's own row is dormant, a transfer the
//! old release left unfinished is settled, a row it left is ignored and
//! reused, leaving or a nickname change racing a transfer stays
//! consistent, concurrent transfers leave one owner, and the limits hold.

mod common;

use axum::http::StatusCode;
use common::groups::{
    Env, Party, call, create_group, env_with_remotes, env_without_edit_rate, id, join, local,
    remote,
};
use common::harness::SIGNED_AT;
use common::legacy;
use common::members::{
    group_with_policy, kick, leave, members, nickname, roster, set_role, write_active_row,
};
use common::{assert_valid, schema};
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::access::Standing;
use re_ofscp_server::groups::model::StoredGroup;
use re_ofscp_server::groups::{Caller, MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use serde::Deserialize;
use serde_json::{Value, json};

/// The transfer id the hand-run steps use.
const T: &str = "xfr_test";

fn now() -> i64 {
    SIGNED_AT.unix_timestamp()
}

async fn open_group(env: &Env, owner: &Party) -> String {
    id(&create_group(env, owner, group_with_policy("group", "open", json!({}))).await)
}

/// `who` added to `g` as a `member` at `at` (unix seconds).
async fn join_at(env: &Env, g: &str, who: &Party, at: i64) {
    assert!(
        env.state
            .groups
            .add_member(g, &who.id(), "member", at)
            .await
            .unwrap()
    );
}

/// Every listed member of `g` as `user -> member`, read as `who`.
async fn listed(env: &Env, who: &Party, g: &str) -> Vec<Value> {
    let (s, page) = members(env, Some(who), g, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    page["items"].as_array().unwrap().clone()
}

fn find<'a>(list: &'a [Value], who: &Party) -> &'a Value {
    let found: Vec<_> = list.iter().filter(|m| m["user"] == who.actor).collect();
    assert_eq!(
        found.len(),
        1,
        "{who:?} listed once in {list:?}",
        who = who.actor
    );
    found[0]
}

async fn standing(env: &Env, group: &StoredGroup, who: &Party) -> Standing {
    env.state
        .groups
        .standing(&Caller::Actor(who.id()), group)
        .await
        .unwrap()
}

async fn stored(env: &Env, g: &str) -> StoredGroup {
    env.state.groups.store.group(g).await.unwrap().unwrap()
}

/// A transfer of `g` from `from` to `to` as the old release committed it
/// under id [`T`], left unfinished: the committed group.
async fn commit_by_hand(env: &Env, g: &str, from: &Party, to: &Party) -> StoredGroup {
    let joined = legacy::mark(env, g, &to.id(), T).await;
    write_active_row(env, g, &from.id(), "admin", now()).await;
    let before = stored(env, g).await;
    legacy::commit(env, &before, &to.id(), joined, T, now())
        .await
        .expect("nothing changed the group")
}

/// Whether `who`'s row of `g` is there and active: as an owner's, dormant.
async fn has_active_row(env: &Env, g: &str, who: &Party) -> bool {
    let store = &env.state.groups.store;
    let row = store.member_row(g, &who.id()).await.unwrap();
    row.is_some_and(|r| r.active)
}

#[tokio::test]
async fn the_owner_hands_the_group_on_and_nobodys_joined_at_moves() {
    let bob = remote("bob", "providerb.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let carol = local(&env, "carol").await;
    let created = create_group(&env, &alice, group_with_policy("group", "open", json!({}))).await;
    let g = id(&created);
    join_at(&env, &g, &bob, now() + 60).await;
    join(&env, &g, &carol, "admin").await;
    nickname(
        &env,
        &alice,
        &g,
        "alice",
        json!({"displayNameOverride": "Al"}),
    )
    .await;
    nickname(
        &env,
        &bob,
        &g,
        &bob.actor,
        json!({"displayNameOverride": "Bobby"}),
    )
    .await;
    let bob_joined = find(&listed(&env, &carol, &g).await, &bob)["joinedAt"].clone();
    assert_eq!(
        find(&listed(&env, &carol, &g).await, &alice)["joinedAt"],
        created["createdAt"]
    );

    // Only the owner may assign `owner`, and only to a member.
    let (s, _) = set_role(&env, &carol, &g, &bob.actor, "owner").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = set_role(&env, &alice, &g, "nobody", "owner").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, m) = set_role(&env, &alice, &g, "alice", "owner").await;
    assert_eq!((s, &m["role"]), (StatusCode::OK, &json!("owner")));

    env.clock.set(SIGNED_AT + time::Duration::seconds(120));
    let (s, m) = set_role(&env, &alice, &g, &bob.actor, "owner").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_valid(&schema("member.json"), &m);
    assert_eq!(
        (&m["user"], &m["role"]),
        (&json!(bob.actor), &json!("owner"))
    );
    assert_eq!(m["displayNameOverride"], "Bobby", "the nickname follows");
    assert_eq!(
        m["joinedAt"], bob_joined,
        "the new owner keeps their joinedAt"
    );

    let (_, group) = call(&env, Some(&alice), "GET", &format!("/api/groups/{g}"), None).await;
    assert_eq!(group["owner"], json!(bob.actor));
    assert_eq!(group["membership"]["role"], "admin");
    assert_eq!(group["membership"]["displayNameOverride"], "Al");
    let list = listed(&env, &alice, &g).await;
    assert_eq!(list.len(), 3, "one owner, listed once: {list:?}");
    assert_eq!(find(&list, &bob)["role"], "owner");
    assert_eq!(find(&list, &bob)["joinedAt"], bob_joined);
    assert_eq!(find(&list, &alice)["role"], "admin");
    assert_eq!(
        find(&list, &alice)["joinedAt"],
        created["createdAt"],
        "the former owner keeps theirs: the group's creation"
    );
    assert_eq!(stored(&env, &g).await.transfer, None, "nothing to finish");
    assert!(
        has_active_row(&env, &g, &bob).await,
        "bob's membership row stays, dormant while he owns the group"
    );

    // The new owner is bound as the old one was; the old one is free.
    assert_eq!(leave(&env, &bob, &g).await, StatusCode::CONFLICT);
    let (s, _) = set_role(&env, &alice, &g, "carol", "owner").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(leave(&env, &alice, &g).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn the_sweeper_settles_a_transfer_the_old_release_left() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;
    let store = &env.state.groups.store;
    let handed = commit_by_hand(&env, &g, &alice, &bob).await;

    // Unfinished, read straight from the store: bob's old row is still
    // there, yet bob stands as the owner and alice as an admin.
    let group = stored(&env, &g).await;
    assert_eq!(group.transfer, handed.transfer);
    assert_eq!(group.transfer.as_ref().map(|t| t.id.as_str()), Some(T));
    assert!(store.member_row(&g, &bob.id()).await.unwrap().is_some());
    assert_eq!(standing(&env, &group, &bob).await, Standing::Owner);
    assert_eq!(
        standing(&env, &group, &alice).await,
        Standing::Member("admin".into())
    );

    // The sweeper, before any route settles it, settles it: the record
    // goes, the revision moves, bob's row stays, dormant.
    env.state.groups.sweep(now() + 2).await.unwrap();
    let settled = stored(&env, &g).await;
    assert_eq!(settled.transfer, None);
    assert_eq!(settled.revision, group.revision + 1);
    assert!(has_active_row(&env, &g, &bob).await);
    assert_eq!(standing(&env, &settled, &bob).await, Standing::Owner);
    assert_eq!(
        store.role_of(&g, &alice.id()).await.unwrap().as_deref(),
        Some("admin")
    );
    // Settling again changes nothing.
    env.state.groups.sweep(now() + 3).await.unwrap();
    assert_eq!(roster(&env, &carol, &g).await.len(), 3);
}

#[tokio::test]
async fn a_membership_change_settles_an_old_transfer_first() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    commit_by_hand(&env, &g, &alice, &bob).await;
    // The new owner demotes the old one: the transfer is settled first.
    let (s, m) = set_role(&env, &bob, &g, "alice", "member").await;
    assert_eq!((s, &m["role"]), (StatusCode::OK, &json!("member")), "{m}");
    assert_eq!(stored(&env, &g).await.transfer, None);
    let list = listed(&env, &bob, &g).await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(find(&list, &bob)["role"], "owner");
}

#[tokio::test]
async fn a_row_left_for_the_owner_by_a_crash_before_the_commit_is_ignored() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let created = create_group(&env, &alice, group_with_policy("group", "open", json!({}))).await;
    let g = id(&created);
    join(&env, &g, &bob, "member").await;
    // Step 3 of a transfer, an hour on, then a crash.
    let later = now() + 3600;
    write_active_row(&env, &g, &alice.id(), "admin", later).await;

    let group = stored(&env, &g).await;
    assert_eq!(standing(&env, &group, &alice).await, Standing::Owner);
    let list = listed(&env, &bob, &g).await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(find(&list, &alice)["role"], "owner");
    let (_, me) = call(&env, Some(&alice), "GET", &format!("/api/groups/{g}"), None).await;
    assert_eq!(me["membership"]["role"], "owner");

    // A real transfer reuses the row, with the owner's own joinedAt.
    let (s, m) = set_role(&env, &alice, &g, "bob", "owner").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    let list = listed(&env, &bob, &g).await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(find(&list, &alice)["role"], "admin");
    assert_eq!(find(&list, &alice)["joinedAt"], created["createdAt"]);
}

#[tokio::test]
async fn a_row_an_old_transfer_left_is_rewritten_by_the_next() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;
    let store = &env.state.groups.store;
    commit_by_hand(&env, &g, &alice, &bob).await;
    env.state.groups.sweep(now() + 1).await.unwrap();

    // Bob hands the group on within the same second: the row the old
    // release left him is written whole, as the former owner's.
    let (s, m) = set_role(&env, &bob, &g, "carol", "owner").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    let row = store.member_row(&g, &bob.id()).await.unwrap().unwrap();
    assert_eq!(row.role, "admin");
    assert!(row.active);
    let version = row.version.unwrap_or_default();
    assert!(version.starts_with("m:"), "a version of its own: {version}");
    assert_eq!(stored(&env, &g).await.owner, carol.id());
    assert_eq!(roster(&env, &alice, &g).await.len(), 3);
}

#[tokio::test]
async fn concurrent_transfers_leave_exactly_one_owner() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;

    let (to_bob, to_carol) = tokio::join!(
        set_role(&env, &alice, &g, "bob", "owner"),
        set_role(&env, &alice, &g, "carol", "owner"),
    );
    let ok = [&to_bob, &to_carol]
        .iter()
        .filter(|(s, _)| *s == StatusCode::OK)
        .count();
    assert_eq!(ok, 1, "{to_bob:?} {to_carol:?}");
    for (s, p) in [&to_bob, &to_carol] {
        assert!(
            [StatusCode::OK, StatusCode::FORBIDDEN, StatusCode::CONFLICT].contains(s),
            "{s} {p}"
        );
    }
    let (winner, loser) = if to_bob.0 == StatusCode::OK {
        (&bob, &carol)
    } else {
        (&carol, &bob)
    };
    let group = stored(&env, &g).await;
    assert_eq!(group.owner, winner.id());
    assert_eq!(group.transfer, None);
    let list = listed(&env, &alice, &g).await;
    assert_eq!(list.len(), 3, "{list:?}");
    assert_eq!(find(&list, winner)["role"], "owner");
    assert_eq!(find(&list, loser)["role"], "member");
    assert_eq!(find(&list, &alice)["role"], "admin");
}

#[tokio::test]
async fn leaving_or_a_kick_during_a_transfer_fences_it() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let dave = local(&env, "dave").await;
    let g = open_group(&env, &alice).await;
    for p in [&bob, &carol, &dave] {
        join(&env, &g, p, "member").await;
    }

    // Without a transfer in flight, leaving does not touch the group.
    let before = stored(&env, &g).await;
    assert_eq!(leave(&env, &dave, &g).await, StatusCode::NO_CONTENT);
    assert_eq!(stored(&env, &g).await.revision, before.revision);

    // The old release's transfer to bob has marked him and read the
    // group; bob leaves, which moves the revision.
    let bob_joined = legacy::mark(&env, &g, &bob.id(), T).await;
    let read = stored(&env, &g).await;
    assert_eq!(leave(&env, &bob, &g).await, StatusCode::NO_CONTENT);
    let late = legacy::commit(&env, &read, &bob.id(), bob_joined, T, now()).await;
    assert_eq!(late, None, "the transfer can no longer commit");
    assert_eq!(stored(&env, &g).await.owner, alice.id());

    // The same for a kick.
    let carol_joined = legacy::mark(&env, &g, &carol.id(), "xfr_other").await;
    let read = stored(&env, &g).await;
    assert_eq!(
        kick(&env, &alice, &g, "carol").await,
        StatusCode::NO_CONTENT
    );
    let late = legacy::commit(&env, &read, &carol.id(), carol_joined, "xfr_other", now()).await;
    assert_eq!(late, None);
    assert_eq!(roster(&env, &alice, &g).await.len(), 1);
}

#[tokio::test]
async fn a_transfer_that_committed_first_wins_over_a_removal() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    commit_by_hand(&env, &g, &alice, &bob).await;
    // A removal of bob now finds him the owner: refused, nothing changed.
    let removed = env.state.groups.remove_member(&g, &bob.id()).await;
    assert!(removed.is_err(), "{removed:?}");
    env.state.groups.sweep(now() + 1).await.unwrap();
    assert!(has_active_row(&env, &g, &bob).await, "dormant, untouched");
    assert_eq!(stored(&env, &g).await.owner, bob.id());
    let list = listed(&env, &bob, &g).await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(find(&list, &bob)["role"], "owner");
}

#[tokio::test]
async fn nicknames_set_during_a_transfer_are_kept() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;
    let store = &env.state.groups.store;

    // Bob renamed himself on his row after the old release's commit read
    // it: settling carries the name to the group.
    commit_by_hand(&env, &g, &alice, &bob).await;
    legacy::set_nickname(&env, &g, &bob.id(), Some("Bobby")).await;
    env.state.groups.sweep(now() + 1).await.unwrap();
    assert_eq!(
        stored(&env, &g).await.owner_display_name.as_deref(),
        Some("Bobby")
    );

    // Bob, owning, renames himself: a new revision, so a transfer that
    // read the group before can no longer commit.
    let read = stored(&env, &g).await;
    let (s, _) = nickname(&env, &bob, &g, "bob", json!({"displayNameOverride": "B"})).await;
    assert_eq!(s, StatusCode::OK);
    let renamed = stored(&env, &g).await;
    assert_eq!(renamed.owner_display_name.as_deref(), Some("B"));
    assert_eq!(
        renamed.revision,
        read.revision + 1,
        "a rename is a revision"
    );
    let carol_joined = legacy::mark(&env, &g, &carol.id(), "xfr_c").await;
    let late = legacy::commit(&env, &read, &carol.id(), carol_joined, "xfr_c", now()).await;
    assert_eq!(late, None);
    // A transfer now hands the group on with the name as it is.
    let (s, _) = set_role(&env, &bob, &g, "carol", "owner").await;
    assert_eq!(s, StatusCode::OK);
    let row = store.member(&g, &bob.id()).await.unwrap().unwrap();
    assert_eq!(row.display_name.as_deref(), Some("B"));
}

#[tokio::test]
async fn a_transfer_respects_both_parties_limits() {
    // Reaches a limit or races far past the edit rate (decision 0026, *Rates*).
    let env = env_without_edit_rate(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    let g = open_group(&env, &alice).await;
    join(&env, &g, &bob, "member").await;
    join(&env, &g, &carol, "member").await;

    // Bob owns as many groups as allowed: he may not be handed another.
    for _ in 0..MAX_GROUPS_PER_OWNER {
        open_group(&env, &bob).await;
    }
    let (s, p) = set_role(&env, &alice, &g, "bob", "owner").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");

    // Alice is in as many groups as allowed: handing this one on would
    // make it one more.
    for i in 0..MAX_MEMBERSHIPS_PER_ACTOR {
        let other = format!("grp_elsewhere{i}");
        write_active_row(&env, &other, &alice.id(), "member", now()).await;
    }
    let (s, p) = set_role(&env, &alice, &g, "carol", "owner").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    assert_eq!(stored(&env, &g).await.owner, alice.id());
    assert_eq!(roster(&env, &bob, &g).await.len(), 3);
}

/// A group created before `owner_display_name` was written at creation has
/// no such field, which no filter matches. The commit guards only on the
/// revision, which every group has, so the transfer goes through and keeps
/// the nicknames.
#[tokio::test]
async fn a_group_older_than_the_nickname_field_still_hands_on() {
    #[derive(Deserialize)]
    struct Copied {
        doc: String,
    }
    let bob = remote("bob", "providerb.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let template =
        id(&create_group(&env, &alice, group_with_policy("public", "open", json!({}))).await);
    let doc = env
        .state
        .db
        .fetch::<Copied>(
            &Ql::new("Group.filter(.group_id == ")
                .str(&template)
                .raw(")"),
        )
        .await
        .unwrap()
        .remove(0)
        .data
        .doc;
    let g = "grp_legacy0000000000000000000000";
    let q = Ql::new("Group.create({ group_id: ")
        .str(g)
        .raw(", owner: ")
        .str(&alice.id().to_string())
        .raw(", name: \"legacy\", tier: \"public\", join_policy: \"open\", status: \"active\"")
        .raw(", revision: 0, doc: ")
        .str(&doc)
        .raw(", created_at: ")
        .unix_seconds(now())
        .raw(", updated_at: ")
        .unix_seconds(now())
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
    join(&env, g, &bob, "member").await;
    nickname(
        &env,
        &bob,
        g,
        &bob.actor,
        json!({"displayNameOverride": "Bobby"}),
    )
    .await;

    let (s, m) = set_role(&env, &alice, g, &bob.actor, "owner").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["displayNameOverride"], "Bobby");
    let after = stored(&env, g).await;
    assert_eq!(after.owner, bob.id());
    assert!(after.transfer.is_none(), "nothing left to finish");
    let list = listed(&env, &alice, g).await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(find(&list, &alice)["role"], "admin");
}
