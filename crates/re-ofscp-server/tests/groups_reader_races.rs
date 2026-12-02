//! Reading who belongs to what while a group changes hands (spec §5.7, *My
//! groups*; §6.1, §6.5; docs/decisions/0020, *Who belongs to what*): a group
//! is never missing from a list because it is being handed over, and the
//! owner's own membership row never counts. Over a real rhypedb-server.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::gated::{Gated, Held};
use common::groups::{Env, Party, call, create_channel, env_with_remotes, id, join, local};
use common::harness::SIGNED_AT;
use common::joins::{done, group};
use common::legacy;
use common::members::{delete_row, join_http, mark_deleting, members, write_active_row, write_row};
use futures_util::stream::{self, StreamExt};
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::listing::{HostedEntry, ListingError};
use re_ofscp_server::groups::model::new_group;
use re_ofscp_server::groups::{Groups, MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use re_ofscp_server::privacy::Viewer;
use re_ofscp_server::timefmt;
use serde_json::{Value, json};

/// An actor's own rows.
const ROWS: &str = "Membership.filter(.actor == ";
/// The groups an actor owns.
const OWNED: &str = "Group.filter(.owner == ";
/// The groups of those rows.
const THEIR_GROUPS: &str = "Group.filter(.status == \"active\" && (";
/// One group.
const ONE_GROUP: &str = "Group.filter(.group_id == ";
/// One actor's row in one group.
const ONE_ROW: &str = "Membership.filter(.group_id == ";

fn now() -> i64 {
    SIGNED_AT.unix_timestamp()
}

/// A group of olive's, with mia and bob in it.
struct Scene {
    env: Env,
    olive: Party,
    mia: Party,
    bob: Party,
    g: String,
}

/// The readers under test, each asked whether mia belongs to the group.
#[derive(Clone, Copy, Debug)]
enum Reader {
    /// Her group list, with the role it gives her.
    List,
    /// Whether she shares a group with bob.
    Shares,
    /// Her groups as she sees them herself.
    Visible,
}

const READERS: [Reader; 3] = [Reader::List, Reader::Shares, Reader::Visible];

impl Reader {
    /// Whether `groups` has mia in the group; in the list, as `role`, once.
    async fn has(self, groups: Arc<Groups>, s: &Scene, role: &'static str) -> bool {
        let (mia, bob) = (s.mia.id(), s.bob.id());
        match self {
            Reader::List => {
                let list = groups.hosted_entries(&mia).await.unwrap();
                let here: Vec<_> = list.iter().filter(|e| e.group_id == s.g).collect();
                here.len() == 1 && here[0].role == role
            }
            Reader::Shares => groups.share_a_group(&mia, &bob).await.unwrap(),
            Reader::Visible => {
                let viewer = Viewer::Actor(mia.clone());
                let uris = groups.groups_visible_to(&mia, &viewer).await.unwrap();
                uris == [format!("https://providera.com/api/groups/{}", s.g)]
            }
        }
    }
}

impl Scene {
    async fn new() -> Self {
        let env = env_with_remotes(&[]).await;
        let (olive, mia) = (local(&env, "olive").await, local(&env, "mia").await);
        let bob = local(&env, "bob").await;
        let g = group(&env, &olive, "private", "invite").await;
        join(&env, &g, &mia, "member").await;
        join(&env, &g, &bob, "member").await;
        Self {
            env,
            olive,
            mia,
            bob,
            g,
        }
    }

    fn groups(&self) -> &Arc<Groups> {
        &self.env.state.groups
    }

    async fn hand_over(&self, from: &Party, to: &Party) {
        let (by, to) = (from.id(), to.id());
        let handed = self.groups().change_role(&by, &self.g, &to, Ok("owner"));
        handed.await.unwrap();
    }

    /// Olive's transfer to mia as the old release committed it, left
    /// unfinished: mia owns the group and still has her membership row.
    async fn commit(&self) {
        let store = &self.groups().store;
        let joined = legacy::mark(&self.env, &self.g, &self.mia.id(), "xfr_t").await;
        write_active_row(&self.env, &self.g, &self.olive.id(), "admin", now()).await;
        let before = store.group(&self.g).await.unwrap().unwrap();
        let mia = self.mia.id();
        let handed = legacy::commit(&self.env, &before, &mia, joined, "xfr_t", now()).await;
        assert!(handed.is_some());
    }

    /// `reader`'s answer, with `meanwhile` run while it is held at `needle`.
    async fn read_across(
        &self,
        reader: Reader,
        needle: &'static str,
        role: &'static str,
        meanwhile: impl Future<Output = ()>,
    ) -> bool {
        let mut gated = Gated::new(&self.env, needle).await;
        let groups = gated.groups.clone();
        let reading = reader.has(groups, self, role);
        let changing = async {
            let held = gated.held().await;
            meanwhile.await;
            resume(&gated, held);
        };
        tokio::join!(reading, changing).0
    }

    /// Mia's own entry, with `meanwhile` run while it is held at `needle`.
    async fn entry_across(
        &self,
        needle: &'static str,
        meanwhile: impl Future<Output = ()>,
    ) -> Option<HostedEntry> {
        let mut gated = Gated::new(&self.env, needle).await;
        let (groups, who, g) = (gated.groups.clone(), self.mia.id(), self.g.clone());
        let reading = tokio::spawn(async move { groups.hosted_entry(&who, &g).await });
        let held = gated.held().await;
        meanwhile.await;
        resume(&gated, held);
        done(reading).await.unwrap()
    }
}

/// Let `held` and everything after it through.
fn resume(gated: &Gated, held: Held) {
    gated.hold(None);
    drop(held);
}

/// Memberships of `who` in `n` groups that do not exist: only their number
/// matters.
async fn fill(env: &Env, who: &Party, n: usize) {
    let who = who.id();
    stream::iter(0..n)
        .for_each_concurrent(16, |i| {
            let who = who.clone();
            async move {
                write_active_row(env, &format!("grp_fake{i}"), &who, "member", now()).await;
            }
        })
        .await;
}

#[tokio::test]
async fn becoming_the_owner_before_the_rows_are_read_leaves_no_gap() {
    for reader in READERS {
        let s = Scene::new().await;
        // The transfer runs to its end, so mia has no row any more.
        let over = s.hand_over(&s.olive, &s.mia);
        assert!(
            s.read_across(reader, ROWS, "owner", over).await,
            "{reader:?}"
        );
    }
}

#[tokio::test]
async fn becoming_the_owner_and_keeping_the_row_leaves_no_gap() {
    for reader in READERS {
        for needle in [ROWS, THEIR_GROUPS] {
            let s = Scene::new().await;
            let found = s.read_across(reader, needle, "owner", s.commit()).await;
            assert!(found, "{reader:?} {needle}");
        }
    }
}

#[tokio::test]
async fn becoming_the_owner_after_the_rows_are_read_leaves_no_gap() {
    for reader in READERS {
        let s = Scene::new().await;
        let over = s.hand_over(&s.olive, &s.mia);
        let found = s.read_across(reader, THEIR_GROUPS, "owner", over).await;
        assert!(found, "{reader:?}");
    }
}

#[tokio::test]
async fn handing_the_group_on_meanwhile_leaves_no_gap() {
    for reader in READERS {
        let s = Scene::new().await;
        s.hand_over(&s.olive, &s.mia).await;
        let on = s.hand_over(&s.mia, &s.olive);
        let found = s.read_across(reader, ROWS, "admin", on).await;
        assert!(found, "{reader:?}");
    }
}

#[tokio::test]
async fn the_list_dates_an_owner_found_late_from_the_transfer() {
    for needle in [ROWS, THEIR_GROUPS] {
        let s = Scene::new().await;
        s.env.clock.set(SIGNED_AT + time::Duration::seconds(90));
        let mut gated = Gated::new(&s.env, needle).await;
        let (groups, who) = (gated.groups.clone(), s.mia.id());
        let reading = tokio::spawn(async move { groups.hosted_entries(&who).await });
        let held = gated.held().await;
        s.hand_over(&s.olive, &s.mia).await;
        resume(&gated, held);
        let late = done(reading).await.unwrap();
        assert_eq!(late, s.groups().hosted_entries(&s.mia.id()).await.unwrap());
        let since = timefmt::unix(&late[0].updated_at);
        assert_eq!(since, Some(now() + 90));
    }
}

#[tokio::test]
async fn a_deleted_group_is_not_found_late_either() {
    for reader in READERS {
        let s = Scene::new().await;
        let deleted = async {
            s.hand_over(&s.olive, &s.mia).await;
            let groups = s.groups();
            groups.delete_group(&s.mia.id(), &s.g).await.unwrap();
        };
        let found = s.read_across(reader, ROWS, "owner", deleted).await;
        assert!(!found, "{reader:?}");
    }
}

/// Mia's entry read across her becoming the owner: the group was read while
/// she was a member, and her row, which the transfer leaves her dormant, is
/// read after it. The answer is the one true when the group was read; read
/// afresh, she is the owner.
#[tokio::test]
async fn one_entry_read_across_becoming_the_owner_is_one_that_was_so() {
    let s = Scene::new().await;
    let over = s.hand_over(&s.olive, &s.mia);
    let entry = s.entry_across(ONE_ROW, over).await;
    assert_eq!(entry.unwrap().role, "member");
    let fresh = s.groups().hosted_entry(&s.mia.id(), &s.g).await.unwrap();
    assert_eq!(fresh.unwrap().role, "owner");
}

#[tokio::test]
async fn one_entry_is_gone_when_they_left_or_the_group_went_meanwhile() {
    let s = Scene::new().await;
    let (who, g) = (s.mia.id(), s.g.clone());
    let left = async { s.groups().leave(&who, &g).await.unwrap() };
    assert_eq!(s.entry_across(ONE_ROW, left).await, None);

    let s = Scene::new().await;
    let gone = async {
        s.hand_over(&s.olive, &s.mia).await;
        let groups = s.groups();
        groups.delete_group(&s.mia.id(), &s.g).await.unwrap();
    };
    assert_eq!(s.entry_across(ONE_ROW, gone).await, None);

    // Gone before anything of it was read.
    let s = Scene::new().await;
    let gone = async {
        let groups = s.groups();
        groups.delete_group(&s.olive.id(), &s.g).await.unwrap();
    };
    assert_eq!(s.entry_across(ONE_GROUP, gone).await, None);
}

#[tokio::test]
async fn a_members_entry_dates_from_their_last_role_change() {
    let s = Scene::new().await;
    s.env.clock.set(SIGNED_AT + time::Duration::seconds(90));
    let (by, mia) = (s.olive.id(), s.mia.id());
    let edited = s.groups().change_role(&by, &s.g, &mia, Ok("admin"));
    edited.await.unwrap();
    let list = s.groups().hosted_entries(&mia).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(timefmt::unix(&list[0].updated_at), Some(now() + 90));
    let entry = s.groups().hosted_entry(&mia, &s.g).await.unwrap();
    assert_eq!(entry.as_ref(), list.first());
}

/// The same when the group she was handed is also being deleted by the time
/// her row is read: what was read was so when the group was read, and read
/// afresh there is no entry.
#[tokio::test]
async fn one_entry_read_across_becoming_the_owner_and_a_deletion_was_so() {
    let s = Scene::new().await;
    let gone = async {
        s.hand_over(&s.olive, &s.mia).await;
        // Her row is still there, dormant, and hidden with the group.
        mark_deleting(&s.env, &s.g).await;
    };
    let entry = s.entry_across(ONE_ROW, gone).await;
    assert_eq!(entry.unwrap().role, "member");
    let fresh = s.groups().hosted_entry(&s.mia.id(), &s.g).await.unwrap();
    assert_eq!(fresh, None);
}

#[tokio::test]
async fn an_owners_row_written_meanwhile_is_no_membership_to_the_list_limit() {
    for needle in [ROWS, THEIR_GROUPS] {
        let s = Scene::new().await;
        // With the group, as many memberships as she may hold, and one more.
        fill(&s.env, &s.mia, MAX_MEMBERSHIPS_PER_ACTOR).await;
        assert!(s.groups().hosted_entries(&s.mia.id()).await.is_err());
        let mut gated = Gated::new(&s.env, needle).await;
        let (groups, who) = (gated.groups.clone(), s.mia.id());
        let reading = tokio::spawn(async move { groups.hosted_entries(&who).await });
        let held = gated.held().await;
        // She owns it instead, which leaves her within the limit.
        s.commit().await;
        resume(&gated, held);
        let list = done(reading).await.unwrap();
        assert_eq!(list.len(), 1, "{needle}");
        assert_eq!(list[0].role, "owner", "{needle}");
        // And one more again is over it.
        write_active_row(&s.env, "grp_too_many", &s.mia.id(), "member", now()).await;
        assert!(s.groups().hosted_entries(&s.mia.id()).await.is_err());
    }
}

#[tokio::test]
async fn a_group_handed_over_meanwhile_counts_to_the_list_limit_on_owned_groups() {
    for needle in [ROWS, THEIR_GROUPS] {
        let s = Scene::new().await;
        for i in 0..MAX_GROUPS_PER_OWNER {
            let body = json!({"name": format!("G{i}"), "tier": "public"});
            let fields = new_group(serde_json::from_value(body).unwrap()).unwrap();
            let store = &s.groups().store;
            let made = store.create_group(&s.mia.id(), &fields, now()).await;
            made.unwrap();
        }
        // Exactly as many as she may own are listed, with the one she is in.
        let list = s.groups().hosted_entries(&s.mia.id()).await.unwrap();
        assert_eq!(list.len(), MAX_GROUPS_PER_OWNER + 1);
        let mut gated = Gated::new(&s.env, needle).await;
        let (groups, who) = (gated.groups.clone(), s.mia.id());
        let reading = tokio::spawn(async move { groups.hosted_entries(&who).await });
        let held = gated.held().await;
        s.commit().await;
        resume(&gated, held);
        let refused = done(reading).await;
        assert!(
            matches!(refused, Err(ListingError::TooManyOwned(_))),
            "{needle} {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_new_owners_row_counts_their_group_once() {
    let s = Scene::new().await;
    for i in 1..MAX_GROUPS_PER_OWNER {
        let body = json!({"name": format!("G{i}"), "tier": "public"});
        let fields = new_group(serde_json::from_value(body).unwrap()).unwrap();
        let store = &s.groups().store;
        let made = store.create_group(&s.mia.id(), &fields, now()).await;
        made.unwrap();
    }
    s.commit().await;
    let list = s.groups().hosted_entries(&s.mia.id()).await.unwrap();
    assert_eq!(list.len(), MAX_GROUPS_PER_OWNER);
}

#[tokio::test]
async fn an_owners_row_written_meanwhile_is_no_membership_to_the_join_limit() {
    let s = Scene::new().await;
    let open = group(&s.env, &s.olive, "public", "open").await;
    fill(&s.env, &s.mia, MAX_MEMBERSHIPS_PER_ACTOR - 1).await;
    let mut gated = Gated::new(&s.env, ROWS).await;
    let (groups, who) = (gated.groups.clone(), s.mia.id());
    let joining =
        tokio::spawn(async move { groups.add_member(&open, &who, "member", now()).await });
    let held = gated.held().await;
    s.commit().await;
    resume(&gated, held);
    assert!(done(joining).await.unwrap());
    // Now she holds as many as she may, the owned group's row aside.
    let another = group(&s.env, &s.olive, "public", "open").await;
    let (status, _) = join_http(&s.env, &s.mia, &another, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_group_handed_on_and_left_meanwhile_is_theirs_no_more() {
    for reader in READERS {
        let s = Scene::new().await;
        s.hand_over(&s.olive, &s.mia).await;
        let lost = async {
            s.hand_over(&s.mia, &s.olive).await;
            let (by, mia) = (s.olive.id(), s.mia.id());
            s.groups().kick(&by, &s.g, &mia).await.unwrap();
        };
        assert!(!s.read_across(reader, ROWS, "owner", lost).await);
        // Nor as the admin they were in between.
        let groups = s.groups();
        let list = groups.hosted_entries(&s.mia.id()).await.unwrap();
        assert_eq!(list, [], "{reader:?}");
    }
}

#[tokio::test]
async fn a_group_they_deleted_meanwhile_is_theirs_no_more() {
    for reader in READERS {
        let s = Scene::new().await;
        s.hand_over(&s.olive, &s.mia).await;
        let deleted = async {
            let groups = s.groups();
            groups.delete_group(&s.mia.id(), &s.g).await.unwrap();
        };
        let found = s.read_across(reader, ROWS, "owner", deleted).await;
        assert!(!found, "{reader:?}");
    }
}

#[tokio::test]
async fn a_group_handed_on_after_the_rows_were_read_is_still_theirs_as_a_member() {
    for reader in READERS {
        let s = Scene::new().await;
        s.hand_over(&s.olive, &s.mia).await;
        let mut gated = Gated::new(&s.env, OWNED).await;
        let groups = gated.groups.clone();
        let reading = reader.has(groups, &s, "admin");
        let changing = async {
            drop(gated.held().await);
            // The second read of them, so the rows have been read.
            let held = gated.held().await;
            s.hand_over(&s.mia, &s.olive).await;
            resume(&gated, held);
        };
        assert!(tokio::join!(reading, changing).0, "{reader:?}");
    }
}

#[tokio::test]
async fn losing_groups_at_every_round_fails_the_read_rather_than_show_one() {
    const ROUNDS: usize = 5;
    for lost in [ROUNDS - 1, ROUNDS] {
        let s = Scene::new().await;
        let mut theirs = Vec::new();
        for _ in 0..lost {
            theirs.push(group(&s.env, &s.mia, "private", "invite").await);
        }
        let mut gated = Gated::new(&s.env, ROWS).await;
        let (groups, who) = (gated.groups.clone(), s.mia.id());
        let reading = tokio::spawn(async move { groups.hosted_entries(&who).await });
        for (n, g) in theirs.iter().enumerate() {
            let held = gated.held().await;
            let groups = s.groups();
            groups.delete_group(&s.mia.id(), g).await.unwrap();
            if n + 1 == lost {
                gated.hold(None);
            }
            drop(held);
        }
        let list = done(reading).await;
        if lost < ROUNDS {
            assert_eq!(list.unwrap().len(), 1);
        } else {
            assert!(matches!(list, Err(ListingError::Db(_))), "{list:?}");
        }
    }
}

#[tokio::test]
async fn a_group_that_does_not_decode_is_listed_to_its_owner_and_shared_with_no_one() {
    let s = Scene::new().await;
    let q = Ql::new("Group.filter(.group_id == ")
        .str(&s.g)
        .raw(").update({ tier: \"no-such-tier\" })");
    s.env.state.db.execute(&q).await.unwrap();
    let (groups, olive) = (s.groups(), s.olive.id());
    let list = groups.hosted_entries(&olive).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!((&list[0].group_id, &*list[0].role), (&s.g, "owner"));
    let shared = groups.share_a_group(&olive, &s.bob.id()).await;
    assert!(shared.is_err(), "{shared:?}");
    // Though it is only among what one of them owns.
    let shared = groups.share_a_group(&olive, &olive).await;
    assert!(shared.is_err(), "{shared:?}");
    let viewer = Viewer::Actor(olive.clone());
    let visible = groups.groups_visible_to(&olive, &viewer).await;
    assert!(visible.is_err(), "{visible:?}");
}

/// Everything that lists, counts or grants by membership, as of now.
async fn everything(s: &Scene, channel: &str) -> Value {
    let groups = s.groups();
    let all = [s.olive.id(), s.mia.id(), s.bob.id()];
    let stored = groups.store.group(&s.g).await.unwrap().unwrap();
    let mut seen = Vec::new();
    for who in &all {
        let caller = re_ofscp_server::groups::Caller::Actor(who.clone());
        let viewer = Viewer::Actor(who.clone());
        let readable = groups.readable_channel(who, channel).await.unwrap();
        let own = groups.readable_member_channels(who).await.unwrap();
        let ids = [channel.to_owned()];
        let among = groups.readable_among(who, &ids).await.unwrap();
        seen.push(json!([
            format!("{:?}", groups.standing(&caller, &stored).await.unwrap()),
            format!("{:?}", groups.hosted_entries(who).await.unwrap()),
            format!("{:?}", groups.hosted_entry(who, &s.g).await.unwrap()),
            format!(
                "{:?}",
                groups.get_group(&caller, &s.g).await.unwrap().membership
            ),
            groups.groups_visible_to(who, &viewer).await.unwrap(),
            groups.share_a_group(who, &s.bob.id()).await.unwrap(),
            readable.is_some(),
            own.len(),
            among.channels.len(),
        ]));
    }
    let readers = groups.readers_among(channel, &all).await.unwrap();
    let (status, roster) = members(&s.env, Some(&s.bob), &s.g, "?limit=100").await;
    assert_eq!(status, StatusCode::OK);
    json!([seen, format!("{readers:?}"), roster["items"]])
}

#[tokio::test]
async fn an_owners_own_row_changes_nothing_that_anyone_reads() {
    let s = Scene::new().await;
    let channel = create_channel(&s.env, &s.olive, &s.g, json!({"type": "text"})).await;
    let channel = id(&channel);
    let without = everything(&s, &channel).await;
    for (role, mark) in [
        ("admin", None),
        ("member", Some("xfr_x")),
        ("editor", Some("u:x")),
        ("no-such-role", Some("m:x")),
    ] {
        let (g, owner) = (&s.g, s.olive.id());
        write_active_row(&s.env, g, &owner, role, now() - 50).await;
        if let Some(mark) = mark {
            legacy::mark(&s.env, g, &owner, mark).await;
        }
        assert_eq!(everything(&s, &channel).await, without, "{role} {mark:?}");
        delete_row(&s.env, g, &owner).await;
        // Nor does one that is only pending.
        assert!(write_row(&s.env, g, &owner, role, now()).await);
        assert_eq!(everything(&s, &channel).await, without, "pending {role}");
        delete_row(&s.env, g, &owner).await;
    }
}

#[tokio::test]
async fn an_owners_own_row_does_not_survive_the_groups_deletion() {
    let s = Scene::new().await;
    write_active_row(&s.env, &s.g, &s.olive.id(), "admin", now()).await;
    let path = format!("/api/groups/{}", s.g);
    let (status, _) = call(&s.env, Some(&s.olive), "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let groups = s.groups();
    assert_eq!(groups.hosted_entries(&s.olive.id()).await.unwrap(), []);
    let row = groups.store.member_row(&s.g, &s.olive.id()).await.unwrap();
    assert!(row.is_none());
}
