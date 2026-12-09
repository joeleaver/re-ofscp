//! Where someone stands in a group that changes hands while it is read
//! (docs/decisions/0020, *Where someone stands*): what a read answers was so
//! at one moment, neither missing the new owner nor granting what no moment
//! granted. Over a real rhypedb-server.

mod common;

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::admin::now;
use common::gated::{Gated, Held};
use common::groups::{Env, Party, create_channel, env_without_edit_rate, id, join, local};
use common::harness::SIGNED_AT;
use common::joins::{done, group, patch};
use common::legacy;
use common::members::join_http;
use re_ofscp_server::groups::joining::Joined;
use re_ofscp_server::groups::ops::GroupError;
use re_ofscp_server::groups::{Caller, Groups};
use re_ofscp_server::query::QueryParams;
use re_ofscp_types::Actor;
use serde_json::json;

/// A read of one actor's row of a group, or several actors'.
const ONE_ROW: &str = "Membership.filter(.key == ";
/// A read of one group, or of its members.
const ONE_GROUP: &str = "Group.filter(.group_id == ";
const MEMBERS: &str = "Membership.filter(.group_id == ";
/// How often a read looks.
const LOOKS: usize = 5;

/// A private group of olive's with a channel its admins read, and mia and
/// bob in it.
struct Scene {
    env: Env,
    olive: Party,
    mia: Party,
    bob: Party,
    g: String,
    channel: String,
}

/// What mia is found to be.
#[derive(Clone, Copy, Debug)]
enum Reader {
    Group,
    Channel,
    Standing,
    Readable,
    Among,
    Readers,
    Scopes,
    Own,
}

const READERS: [Reader; 8] = [
    Reader::Group,
    Reader::Channel,
    Reader::Standing,
    Reader::Readable,
    Reader::Among,
    Reader::Readers,
    Reader::Scopes,
    Reader::Own,
];

impl Reader {
    /// Whether mia reads what only the owner and admins do.
    async fn reads(self, groups: Arc<Groups>, s: &Scene) -> bool {
        let (mia, channel) = (s.mia.id(), s.channel.as_str());
        let caller = Caller::Actor(mia.clone());
        match self {
            Reader::Group => match groups.get_group(&caller, &s.g).await {
                Ok(g) => g.membership.is_some_and(|m| m.role != "member"),
                Err(GroupError::Forbidden(_) | GroupError::NotFound(_)) => false,
                Err(e) => panic!("{e:?}"),
            },
            Reader::Channel => match groups.read_channel(&caller, &s.g, channel).await {
                Ok(_) => true,
                Err(GroupError::NotFound(_)) => false,
                Err(e) => panic!("{e:?}"),
            },
            Reader::Standing => {
                let read = s.env.state.groups.store.group(&s.g).await.unwrap();
                let standing = groups.standing(&caller, &read.unwrap()).await.unwrap();
                format!("{standing:?}") != "Member(\"member\")" && standing.is_member()
            }
            Reader::Readable => {
                let found = groups.readable_channel(&mia, channel).await.unwrap();
                found.is_some()
            }
            Reader::Among => {
                let ids = [channel.to_owned()];
                let found = groups.readable_among(&mia, &ids).await.unwrap();
                !found.channels.is_empty()
            }
            Reader::Readers => {
                let all = [s.olive.id(), s.mia.id(), s.bob.id()];
                let found = groups.readers_among(channel, &all).await.unwrap();
                found.contains(&mia)
            }
            Reader::Scopes => {
                let found = groups.readable_member_channel(&mia, channel).await;
                found.unwrap().is_some()
            }
            Reader::Own => {
                let found = groups.readable_member_channels(&mia).await.unwrap();
                !found.is_empty()
            }
        }
    }
}

impl Scene {
    async fn new() -> Self {
        // The owner's changes, test after test, run far past the edit
        // rate (decision 0026, *Rates*), which is not what these test.
        let env = env_without_edit_rate(&[]).await;
        let (olive, mia) = (local(&env, "olive").await, local(&env, "mia").await);
        let bob = local(&env, "bob").await;
        let g = group(&env, &olive, "private", "invite").await;
        let body = json!({"type": "text", "permissions": {"view": ["admin"]}});
        let channel = id(&create_channel(&env, &olive, &g, body).await);
        join(&env, &g, &mia, "member").await;
        join(&env, &g, &bob, "member").await;
        Self {
            env,
            olive,
            mia,
            bob,
            g,
            channel,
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

    async fn kick(&self, by: &Party, who: &Party) {
        let (by, who) = (by.id(), who.id());
        let kicked = self.groups().kick(&by, &self.g, &who);
        kicked.await.unwrap();
    }

    /// `reader`'s answer, with `meanwhile` run while it is held at `needle`.
    async fn across(
        &self,
        reader: Reader,
        needle: &'static str,
        meanwhile: impl Future<Output = ()>,
    ) -> bool {
        let mut gated = Gated::new(&self.env, needle).await;
        let reading = reader.reads(gated.groups.clone(), self);
        let changing = async {
            let held = gated.held().await;
            meanwhile.await;
            resume(&gated, held);
        };
        tokio::join!(reading, changing).0
    }

    /// Mia's answer from `reader`, with her made the owner before her row is
    /// looked for and `after` run before the group is read again.
    async fn across_both(&self, reader: Reader, after: impl Future<Output = ()>) -> bool {
        let mut gated = Gated::new(&self.env, ONE_ROW).await;
        let reading = reader.reads(gated.groups.clone(), self);
        let changing = async {
            let held = gated.held().await;
            self.hand_over(&self.olive, &self.mia).await;
            gated.hold(Some(ONE_GROUP));
            drop(held);
            let held = gated.held().await;
            after.await;
            resume(&gated, held);
        };
        tokio::join!(reading, changing).0
    }

    /// Run `reading` with the group edited during each of its first `n`
    /// looks, each held at `needle`.
    async fn moving<T>(
        &self,
        needle: &'static str,
        n: usize,
        reading: impl Future<Output = T>,
        mut gated: Gated,
    ) -> T {
        gated.hold(Some(needle));
        let moving = async {
            for i in 1..=n {
                let held = gated.held().await;
                patch(
                    &self.env,
                    &self.olive,
                    &self.g,
                    json!({"name": format!("N{i}")}),
                )
                .await;
                if i == n {
                    gated.hold(None);
                }
                drop(held);
            }
        };
        tokio::join!(reading, moving).0
    }

    async fn members(&self, groups: &Groups, by: &Actor) -> Result<Vec<String>, GroupError> {
        let query = whole();
        let page = groups
            .list_members(by, &self.g, &query, self.env.state.profiles.as_ref())
            .await?;
        let mut all: Vec<String> = page
            .items
            .iter()
            .map(|m| format!("{} {}", m.user.handle(), m.role))
            .collect();
        all.sort();
        Ok(all)
    }
}

/// The first page, and all of it.
fn whole() -> QueryParams {
    QueryParams::parse(Some("direction=forward&limit=50"))
}

/// Let `held` and everything after it through.
fn resume(gated: &Gated, held: Held) {
    gated.hold(None);
    drop(held);
}

#[tokio::test]
async fn becoming_the_owner_meanwhile_is_never_missed() {
    for reader in READERS {
        let s = Scene::new().await;
        let over = s.hand_over(&s.olive, &s.mia);
        assert!(s.across(reader, ONE_ROW, over).await, "{reader:?}");
    }
}

/// A transfer leaves the new owner their row, dormant: still `member`, still
/// active, and no reader goes by it.
#[tokio::test]
async fn an_owner_whose_row_is_still_there_is_the_owner() {
    for reader in READERS {
        let s = Scene::new().await;
        let over = async {
            s.hand_over(&s.olive, &s.mia).await;
            let store = &s.groups().store;
            let row = store.member_row(&s.g, &s.mia.id()).await.unwrap().unwrap();
            assert_eq!((row.role.as_str(), row.active), ("member", true));
        };
        assert!(s.across(reader, ONE_ROW, over).await, "{reader:?}");
    }
}

#[tokio::test]
async fn being_handed_the_group_and_handing_it_back_is_not_missed_either() {
    for reader in READERS {
        let s = Scene::new().await;
        let back = s.hand_over(&s.mia, &s.olive);
        assert!(s.across_both(reader, back).await, "{reader:?}");
    }
}

#[tokio::test]
async fn a_former_owner_who_was_kicked_gains_nothing() {
    for reader in READERS {
        let s = Scene::new().await;
        let out = async {
            s.hand_over(&s.mia, &s.olive).await;
            s.kick(&s.olive, &s.mia).await;
        };
        assert!(!s.across_both(reader, out).await, "{reader:?}");

        let s = Scene::new().await;
        let out = async {
            s.hand_over(&s.olive, &s.mia).await;
            s.hand_over(&s.mia, &s.olive).await;
            s.kick(&s.olive, &s.mia).await;
        };
        assert!(!s.across(reader, ONE_ROW, out).await, "{reader:?}");
    }
}

#[tokio::test]
async fn a_group_deleted_meanwhile_is_gone() {
    for reader in READERS {
        let s = Scene::new().await;
        let gone = async {
            s.hand_over(&s.olive, &s.mia).await;
            let groups = s.groups();
            groups.delete_group(&s.mia.id(), &s.g).await.unwrap();
        };
        assert!(!s.across(reader, ONE_ROW, gone).await, "{reader:?}");
    }
}

#[tokio::test]
async fn a_group_that_never_holds_still_is_shown_to_no_one_else() {
    let s = Scene::new().await;
    let (by, mia) = (s.olive.id(), s.mia.id());
    let edited = s.groups().change_role(&by, &s.g, &mia, Ok("admin"));
    edited.await.unwrap();
    for reader in READERS {
        for (n, read) in [(LOOKS - 1, true), (LOOKS, false)] {
            let gated = Gated::new(&s.env, ONE_ROW).await;
            let reading = reader.reads(gated.groups.clone(), &s);
            let found = s.moving(ONE_ROW, n, reading, gated).await;
            assert_eq!(found, read, "{reader:?} {n}");
        }
    }
}

#[tokio::test]
async fn the_owner_and_outsiders_unsigned_are_placed_by_one_read() {
    let s = Scene::new().await;
    let gated = Gated::new(&s.env, ONE_ROW).await;
    let owner = Caller::Actor(s.olive.id());
    gated.groups.get_group(&owner, &s.g).await.unwrap();
    let refused = gated.groups.get_group(&Caller::Anonymous, &s.g).await;
    assert!(
        matches!(refused, Err(GroupError::Forbidden(_))),
        "{refused:?}"
    );
    let only = [s.olive.id()];
    let readers = gated.groups.readers_among(&s.channel, &only).await;
    let readers = readers.unwrap();
    assert_eq!(readers.len(), 1);
    assert!(gated.none_held());
}

#[tokio::test]
async fn a_group_deleted_once_the_row_was_read_is_gone() {
    for reader in READERS {
        let s = Scene::new().await;
        let (by, mia) = (s.olive.id(), s.mia.id());
        let edited = s.groups().change_role(&by, &s.g, &mia, Ok("admin"));
        edited.await.unwrap();
        let mut gated = Gated::new(&s.env, ONE_ROW).await;
        let reading = reader.reads(gated.groups.clone(), &s);
        let changing = async {
            let held = gated.held().await;
            gated.hold(Some(ONE_GROUP));
            drop(held);
            let held = gated.held().await;
            s.groups().delete_group(&by, &s.g).await.unwrap();
            resume(&gated, held);
        };
        assert!(!tokio::join!(reading, changing).0, "{reader:?}");
    }
}

#[tokio::test]
async fn looks_are_paused_between() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, ONE_ROW).await;
    let reading = Reader::Readable.reads(gated.groups.clone(), &s);
    let moving = async {
        let mut paused = Duration::ZERO;
        let mut held = gated.held().await;
        for i in 1..=LOOKS {
            let body = json!({"name": format!("N{i}")});
            patch(&s.env, &s.olive, &s.g, body).await;
            let released = Instant::now();
            drop(held);
            if i == LOOKS {
                break;
            }
            held = gated.held().await;
            paused += released.elapsed();
        }
        paused
    };
    let (_, paused) = tokio::join!(reading, moving);
    assert!(paused >= Duration::from_millis(75), "{paused:?}");
}

#[tokio::test]
async fn readers_who_need_no_rows_need_no_second_read() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, ONE_GROUP).await;
    let (groups, olive, channel) = (gated.groups.clone(), s.olive.id(), s.channel.clone());
    let reading = tokio::spawn(async move { groups.readers_among(&channel, &[olive]).await });
    drop(gated.held().await);
    assert_eq!(done(reading).await.unwrap().len(), 1);
    assert!(gated.none_held());
}

#[tokio::test]
async fn a_transfer_the_old_release_committed_meanwhile_is_read_as_committed() {
    let s = Scene::new().await;
    let (by, bob) = (s.olive.id(), s.bob.id());
    let edited = s.groups().change_role(&by, &s.g, &bob, Ok("admin"));
    edited.await.unwrap();
    let mut gated = Gated::new(&s.env, ONE_ROW).await;
    let (groups, g) = (gated.groups.clone(), s.g.clone());
    let query = whole();
    let acting = tokio::spawn(async move { groups.list_requests(&bob, &g, &query).await });
    let held = gated.held().await;
    // The old release hands the group to mia meanwhile, unfinished.
    let (store, mia) = (&s.groups().store, s.mia.id());
    let joined = legacy::mark(&s.env, &s.g, &mia, "xfr_t").await;
    let before = store.group(&s.g).await.unwrap().unwrap();
    let handed = legacy::commit(&s.env, &before, &mia, joined, "xfr_t", 0).await;
    assert!(handed.is_some());
    resume(&gated, held);
    // A reader settles nothing (decision 0020): it reads the group as
    // committed, and the sweeper settles it.
    done(acting).await.unwrap();
    let now = store.group(&s.g).await.unwrap().unwrap();
    assert_eq!(now.owner, mia);
    assert!(now.transfer.is_some());
    s.groups().sweep(0).await.unwrap();
    let settled = store.group(&s.g).await.unwrap().unwrap();
    assert!(settled.transfer.is_none());
    assert_eq!(settled.owner, mia);
}

#[tokio::test]
async fn an_outsider_refused_the_members_reads_none() {
    let s = Scene::new().await;
    let gated = Gated::new(&s.env, MEMBERS).await;
    let (groups, g) = (gated.groups.clone(), s.g.clone());
    let outsider = Actor::parse_canonical("olaf@remote.example").unwrap();
    let query = whole();
    let profiles = s.env.state.profiles.clone();
    let reading = tokio::spawn(async move {
        groups
            .list_members(&outsider, &g, &query, profiles.as_ref())
            .await
    });
    let refused = done(reading).await;
    assert!(
        matches!(
            refused,
            Err(GroupError::Forbidden(_) | GroupError::NotFound(_))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn acting_on_a_group_that_never_holds_still_is_409() {
    let s = Scene::new().await;
    let (by, mia) = (s.olive.id(), s.mia.id());
    let edited = s.groups().change_role(&by, &s.g, &mia, Ok("admin"));
    edited.await.unwrap();
    let cases = [(LOOKS - 1, true), (LOOKS, false)];
    for ((n, settles), managing) in cases.into_iter().flat_map(|c| [(c, false), (c, true)]) {
        let gated = Gated::new(&s.env, ONE_ROW).await;
        let groups = gated.groups.clone();
        let acting = async {
            if managing {
                let req = serde_json::from_value(json!({"type": "text"})).unwrap();
                groups
                    .create_channel(&mia, &s.g, req, now(&s.env))
                    .await
                    .map(drop)
            } else {
                groups.list_requests(&mia, &s.g, &whole()).await.map(drop)
            }
        };
        let outcome = s.moving(ONE_ROW, n, acting, gated).await;
        if settles {
            outcome.unwrap();
        } else {
            let why = "the group kept changing; retry";
            assert!(
                matches!(outcome, Err(GroupError::Conflict(w)) if w == why),
                "{outcome:?}"
            );
        }
    }
}

#[tokio::test]
async fn someone_handed_the_group_meanwhile_acts_as_its_owner() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, ONE_ROW).await;
    let (groups, mia, g) = (gated.groups.clone(), s.mia.id(), s.g.clone());
    let query = whole();
    let acting = tokio::spawn(async move { groups.list_requests(&mia, &g, &query).await });
    let held = gated.held().await;
    s.hand_over(&s.olive, &s.mia).await;
    resume(&gated, held);
    done(acting).await.unwrap();
}

#[tokio::test]
async fn the_member_list_has_one_owner_and_everyone_while_the_group_changes_hands() {
    for (needle, by_mia) in [
        (ONE_ROW, false),
        (MEMBERS, false),
        (ONE_ROW, true),
        (MEMBERS, true),
    ] {
        let s = Scene::new().await;
        let mut gated = Gated::new(&s.env, needle).await;
        let groups = gated.groups.clone();
        let by = if by_mia { s.mia.id() } else { s.bob.id() };
        let listing = s.members(&groups, &by);
        let changing = async {
            let held = gated.held().await;
            s.hand_over(&s.olive, &s.mia).await;
            resume(&gated, held);
        };
        let (list, ()) = tokio::join!(listing, changing);
        let list = list.unwrap();
        let want = ["bob member", "mia owner", "olive admin"];
        assert_eq!(list, want, "{needle} {by_mia}");
    }
}

#[tokio::test]
async fn the_member_list_is_refused_to_a_former_owner_who_was_kicked() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, ONE_ROW).await;
    let groups = gated.groups.clone();
    let mia = s.mia.id();
    let listing = s.members(&groups, &mia);
    let changing = async {
        let held = gated.held().await;
        s.hand_over(&s.olive, &s.mia).await;
        s.hand_over(&s.mia, &s.olive).await;
        s.kick(&s.olive, &s.mia).await;
        resume(&gated, held);
    };
    let (list, ()) = tokio::join!(listing, changing);
    assert!(matches!(list, Err(GroupError::Forbidden(_))), "{list:?}");
}

#[tokio::test]
async fn the_member_list_of_a_group_that_never_holds_still_is_409() {
    let s = Scene::new().await;
    let bob = s.bob.id();
    for (n, settles) in [(LOOKS - 1, true), (LOOKS, false)] {
        let gated = Gated::new(&s.env, MEMBERS).await;
        let groups = gated.groups.clone();
        let list = s.moving(MEMBERS, n, s.members(&groups, &bob), gated).await;
        if settles {
            assert_eq!(list.unwrap().len(), 3);
        } else {
            assert!(matches!(list, Err(GroupError::Conflict(_))), "{list:?}");
        }
    }
}

#[tokio::test]
async fn joining_a_group_one_was_handed_meanwhile_is_no_join() {
    let s = Scene::new().await;
    let mut gated = Gated::new(&s.env, ONE_ROW).await;
    let (groups, mia, g) = (gated.groups.clone(), s.mia.id(), s.g.clone());
    let joining = tokio::spawn(async move { groups.join(&mia, &g, b"").await });
    let held = gated.held().await;
    s.hand_over(&s.olive, &s.mia).await;
    resume(&gated, held);
    match done(joining).await.unwrap() {
        Joined::Already(m) => assert_eq!(m.role, "owner"),
        other => panic!("{other:?}"),
    }
}

/// Adding a member who became the owner after the group was read, or
/// before, adds nothing: their row, dormant since the transfer, is left as
/// the transfer wrote it.
#[tokio::test]
async fn adding_someone_who_became_the_owner_meanwhile_adds_nothing() {
    for needle in [ONE_GROUP, ONE_ROW] {
        let s = Scene::new().await;
        let mut gated = Gated::new(&s.env, needle).await;
        let (groups, mia, g) = (gated.groups.clone(), s.mia.id(), s.g.clone());
        let now = SIGNED_AT.unix_timestamp();
        let adding = tokio::spawn(async move { groups.add_member(&g, &mia, "member", now).await });
        let held = gated.held().await;
        s.hand_over(&s.olive, &s.mia).await;
        let store = &s.groups().store;
        let dormant = store.member_row(&s.g, &s.mia.id()).await.unwrap();
        resume(&gated, held);
        assert!(!done(adding).await.unwrap(), "{needle}");
        let row = store.member_row(&s.g, &s.mia.id()).await.unwrap();
        assert_eq!(row, dormant, "{needle}");
        let group = store.group(&s.g).await.unwrap().unwrap();
        assert_eq!(group.owner, s.mia.id(), "{needle}");
    }
    // And joining for real still does.
    let s = Scene::new().await;
    let open = group(&s.env, &s.olive, "public", "open").await;
    let (status, _) = join_http(&s.env, &s.mia, &open, None).await;
    assert_eq!(status, axum::http::StatusCode::CREATED);
}
