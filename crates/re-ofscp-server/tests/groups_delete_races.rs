//! A group's deletion interleaved, statement by statement, with changes of
//! the group it was judged against (docs/decisions/0014, *Deletion without
//! transactions*): it deletes only a group its caller still owns. Over a
//! real rhypedb-server.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use common::gated::{Gated, Held};
use common::groups::{
    Env, Party, call, create_channel, create_group, env_with_remotes, join, local,
};
use common::harness::SIGNED_AT;
use common::joins::{done, group, patch};
use re_ofscp_server::db::Ql;
use re_ofscp_server::groups::model::{StoredGroup, new_group};
use re_ofscp_server::groups::ops::GroupError;
use re_ofscp_server::groups::{AccessChange, MAX_GROUPS_PER_OWNER, MembershipListener};
use re_ofscp_server::problem::Problem;
use re_ofscp_types::Actor;
use re_ofscp_types::groups::Group;
use serde::Deserialize;
use serde_json::json;

/// The write that begins a deletion: held, it has judged and written
/// nothing.
const MARK: &str = ".update({ status: \"deleting\"";
/// How often a deletion judges.
const JUDGEMENTS: usize = 20;

type Delete = tokio::task::JoinHandle<Result<(), GroupError>>;
type Create = tokio::task::JoinHandle<Result<Group, GroupError>>;

fn now() -> i64 {
    SIGNED_AT.unix_timestamp()
}

/// A group of olive's, with a channel, and mia and bob in it.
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
        create_channel(&env, &olive, &g, json!({"type": "text", "name": "c"})).await;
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

    /// Olive's deletion of the group, held before its write.
    async fn delete(&self) -> (Gated, Held, Delete) {
        let mut gated = Gated::new(&self.env, MARK).await;
        let (groups, by, gid) = (gated.groups.clone(), self.olive.id(), self.g.clone());
        let delete = tokio::spawn(async move { groups.delete_group(&by, &gid).await });
        let held = gated.held().await;
        (gated, held, delete)
    }

    async fn hand_over(&self, from: &Party, to: &Party) {
        hand_over(&self.env, &self.g, from, to).await;
    }

    async fn sweep(&self) -> usize {
        self.env.state.groups.sweep(now()).await.unwrap()
    }

    /// The group, if it is active.
    async fn stored(&self) -> Option<StoredGroup> {
        self.env.state.groups.store.group(&self.g).await.unwrap()
    }

    /// The group's row: its status and revision, whatever they are.
    async fn row(&self) -> (String, i64) {
        #[derive(Deserialize)]
        struct Raw {
            status: String,
            revision: i64,
        }
        let q = Ql::new("Group.filter(.group_id == ").str(&self.g).raw(")");
        let rows = self.env.state.db.fetch::<Raw>(&q).await.unwrap();
        let row = rows.into_iter().next().unwrap().data;
        (row.status, row.revision)
    }

    /// The group and all it held are there, and `owner`'s.
    async fn assert_whole(&self, owner: &Party, members: &[&Party]) {
        let group = self.stored().await.expect("the group is gone");
        assert_eq!(group.owner, owner.id());
        let store = &self.env.state.groups.store;
        assert_eq!(store.channels(&self.g, 10).await.unwrap().len(), 1);
        for m in members {
            let row = store.member(&self.g, &m.id()).await.unwrap();
            assert!(row.is_some(), "{} lost their membership", m.actor);
        }
    }

    /// Nothing of the group is left, in any status.
    async fn assert_purged(&self) {
        let store = &self.env.state.groups.store;
        assert_eq!(store.group_owner(&self.g).await.unwrap(), None);
        assert!(store.channel_ids(&self.g).await.unwrap().is_empty());
        assert_eq!(store.member_count(&self.g, 10).await.unwrap(), 0);
    }
}

async fn hand_over(env: &Env, g: &str, from: &Party, to: &Party) {
    let (by, to) = (from.id(), to.id());
    let handed = env.state.groups.change_role(&by, g, &to, Ok("owner")).await;
    handed.unwrap();
}

/// Let `held` and everything after it through.
fn resume(gated: &Gated, held: Held) {
    gated.hold(None);
    drop(held);
}

fn forbidden<T: std::fmt::Debug>(outcome: Result<T, GroupError>) -> &'static str {
    match outcome {
        Err(GroupError::Forbidden(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn assert_kept_changing<T: std::fmt::Debug>(outcome: Result<T, GroupError>) {
    match outcome {
        Err(GroupError::Conflict(why)) => assert_eq!(why, "the group kept changing; retry"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_held_deletion_spares_a_group_that_has_another_owner_by_then() {
    let s = Scene::new().await;
    let (gated, held, delete) = s.delete().await;
    let mut changes = gated.groups.subscribe_changes();
    s.hand_over(&s.olive, &s.mia).await;
    resume(&gated, held);
    let why = forbidden(done(delete).await);
    assert_eq!(why, "only the owner may delete a group");
    s.assert_whole(&s.mia, &[&s.olive, &s.bob]).await;
    // Nothing happened, so nobody is told anything did, and nothing is left
    // for the sweeper.
    assert!(changes.try_recv().is_err());
    assert_eq!(s.sweep().await, 0);
    s.assert_whole(&s.mia, &[&s.olive, &s.bob]).await;
}

#[tokio::test]
async fn a_held_deletion_by_a_former_owner_who_left_spares_the_group() {
    let s = Scene::new().await;
    let (gated, held, delete) = s.delete().await;
    s.hand_over(&s.olive, &s.mia).await;
    let groups = &s.env.state.groups;
    groups.leave(&s.olive.id(), &s.g).await.unwrap();
    resume(&gated, held);
    forbidden(done(delete).await);
    s.assert_whole(&s.mia, &[&s.bob]).await;
}

#[tokio::test]
async fn a_deletion_judges_again_when_ownership_went_and_came_back() {
    let s = Scene::new().await;
    let (mut gated, held, delete) = s.delete().await;
    s.hand_over(&s.olive, &s.mia).await;
    s.hand_over(&s.mia, &s.olive).await;
    drop(held);
    // The write judged before the hand-overs took nothing. The deletion read
    // the group again, and olive owns it.
    let again = gated.held().await;
    s.assert_whole(&s.olive, &[&s.mia, &s.bob]).await;
    resume(&gated, again);
    done(delete).await.unwrap();
    s.assert_purged().await;
}

#[tokio::test]
async fn an_edit_meanwhile_does_not_stop_a_deletion() {
    let s = Scene::new().await;
    let (mut gated, mut held, delete) = s.delete().await;
    for n in 0..3 {
        patch(&s.env, &s.olive, &s.g, json!({"name": format!("N{n}")})).await;
        drop(held);
        held = gated.held().await;
    }
    resume(&gated, held);
    done(delete).await.unwrap();
    s.assert_purged().await;
}

#[tokio::test]
async fn a_deletion_of_a_group_that_never_holds_still_gives_up() {
    let s = Scene::new().await;
    let (mut gated, mut held, delete) = s.delete().await;
    let mut changes = gated.groups.subscribe_changes();
    let begun = Instant::now();
    for n in 1..=JUDGEMENTS {
        patch(&s.env, &s.olive, &s.g, json!({"name": format!("N{n}")})).await;
        drop(held);
        if n == JUDGEMENTS {
            break;
        }
        held = gated.held().await;
    }
    // Nothing was written, and the answer is the one an edit gives then.
    let outcome = done(delete).await;
    assert_kept_changing(outcome);
    assert!(gated.none_held());
    // It paused between its tries, 1.7 s in all. Only the lower bound is
    // checked: the edits above take wall-clock time of their own.
    let took = begun.elapsed();
    assert!(took >= Duration::from_millis(1700), "{took:?}");
    s.assert_whole(&s.olive, &[&s.mia, &s.bob]).await;
    // Every write is known to have taken nothing: nothing to announce.
    assert!(changes.try_recv().is_err());
}

#[tokio::test]
async fn a_deletion_that_another_beat_is_404() {
    let s = Scene::new().await;
    let (gated, held, delete) = s.delete().await;
    let mut changes = gated.groups.subscribe_changes();
    let path = format!("/api/groups/{}", s.g);
    let (status, _) = call(&s.env, Some(&s.olive), "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    resume(&gated, held);
    let outcome = done(delete).await;
    let missing = matches!(outcome, Err(GroupError::NotFound("no such group")));
    assert!(missing, "{outcome:?}");
    assert!(changes.try_recv().is_err());
}

#[tokio::test]
async fn a_deletion_stops_a_transfer_that_read_the_group_before_it() {
    let s = Scene::new().await;
    // The commit (T5): the one group write that names a new owner.
    let mut gated = Gated::new(&s.env, ", owner: \"").await;
    let (groups, by, to, gid) = (gated.groups.clone(), s.olive.id(), s.mia.id(), s.g.clone());
    let transfer = tokio::spawn(async move {
        let handed = groups.change_role(&by, &gid, &to, Ok("owner")).await;
        handed.map(|_| ())
    });
    let commit = gated.held().await;
    let groups = &s.env.state.groups;
    groups.delete_group(&s.olive.id(), &s.g).await.unwrap();
    resume(&gated, commit);
    let outcome = done(transfer).await;
    let missing = matches!(outcome, Err(GroupError::NotFound(_)));
    assert!(missing, "{outcome:?}");
    s.assert_purged().await;
}

#[tokio::test]
async fn beginning_a_deletion_moves_the_revision() {
    let s = Scene::new().await;
    let store = &s.env.state.groups.store;
    let read = s.stored().await.unwrap();
    assert!(store.mark_deleting(&read).await.unwrap());
    assert_eq!(s.stored().await, None);
    let begun = ("deleting".to_owned(), read.revision + 1);
    assert_eq!(s.row().await, begun);
    // It is begun once, whichever revision a second attempt goes by.
    assert!(!store.mark_deleting(&read).await.unwrap());
    let mut moved = read;
    moved.revision += 1;
    assert!(!store.mark_deleting(&moved).await.unwrap());
    assert_eq!(s.row().await, begun);
}

#[tokio::test]
async fn beginning_a_deletion_wants_the_owner_and_the_revision_it_was_judged_at() {
    let s = Scene::new().await;
    let store = &s.env.state.groups.store;
    let read = s.stored().await.unwrap();
    let mut others = read.clone();
    others.owner = s.mia.id();
    assert!(!store.mark_deleting(&others).await.unwrap());
    let mut older = read.clone();
    older.revision -= 1;
    assert!(!store.mark_deleting(&older).await.unwrap());
    assert_eq!(s.stored().await, Some(read));
}

#[tokio::test]
async fn a_deletion_that_may_have_landed_is_not_sent_again() {
    let s = Scene::new().await;
    let (gated, held, delete) = s.delete().await;
    let mut changes = gated.groups.subscribe_changes();
    held.cut();
    let outcome = done(delete).await;
    assert!(
        matches!(outcome, Err(GroupError::Unknown(_))),
        "{outcome:?}"
    );
    assert!(gated.none_held(), "sent twice");
    s.assert_whole(&s.olive, &[&s.mia, &s.bob]).await;
    // For all the deletion knows it landed, so live readers check.
    let group_id = s.g.clone();
    assert_eq!(
        changes.try_recv().unwrap(),
        AccessChange::Group { group_id }
    );
}

#[tokio::test]
async fn a_deletion_whose_answer_is_lost_is_an_error_the_sweeper_finishes() {
    let s = Scene::new().await;
    let (gated, held, delete) = s.delete().await;
    let mut changes = gated.groups.subscribe_changes();
    held.lose_answer();
    let outcome = done(delete).await;
    assert!(
        matches!(outcome, Err(GroupError::Unknown(_))),
        "{outcome:?}"
    );
    assert!(gated.none_held(), "sent twice");
    let group_id = s.g.clone();
    assert_eq!(
        changes.try_recv().unwrap(),
        AccessChange::Group { group_id }
    );
    // It landed, but no later step ran without knowing that.
    assert_eq!(s.stored().await, None);
    let store = &s.env.state.groups.store;
    assert!(store.member(&s.g, &s.bob.id()).await.unwrap().is_some());
    assert_eq!(s.sweep().await, 1);
    s.assert_purged().await;
}

async fn owned(env: &Env, who: &Party) -> BTreeSet<String> {
    let owned = env.state.groups.store.all_owned_groups(&who.id()).await;
    owned.unwrap().into_iter().map(|g| g.id).collect()
}

/// A creation of olive's that another beat to the last place she had, held
/// as it takes its group back.
async fn taking_back() -> (Env, Party, String, Gated, Held, Create) {
    let env = env_with_remotes(&[]).await;
    let olive = local(&env, "olive").await;
    let body = || serde_json::from_value(json!({"name": "G"})).unwrap();
    let (fields, store) = (new_group(body()).unwrap(), &env.state.groups.store);
    for _ in 1..MAX_GROUPS_PER_OWNER {
        let made = store.create_group(&olive.id(), &fields, now()).await;
        made.unwrap();
    }
    let mut gated = Gated::new(&env, "Group.create(").await;
    let (groups, by, req) = (gated.groups.clone(), olive.id(), body());
    let create = tokio::spawn(async move { groups.create_group(&by, req, now()).await });
    let creating = gated.held().await;
    create_group(&env, &olive, json!({"name": "Last"})).await;
    let before = owned(&env, &olive).await;
    gated.hold(Some(MARK));
    drop(creating);
    let held = gated.held().await;
    let after = owned(&env, &olive).await;
    let g = after.difference(&before).next().unwrap().clone();
    (env, olive, g, gated, held, create)
}

#[tokio::test]
async fn a_creation_over_the_limit_takes_its_group_back_though_it_was_edited() {
    let (env, olive, g, gated, held, create) = taking_back().await;
    patch(&env, &olive, &g, json!({"name": "Edited"})).await;
    resume(&gated, held);
    forbidden(done(create).await);
    let left = env.state.groups.store.group_owner(&g).await.unwrap();
    assert_eq!(left, None);
}

#[tokio::test]
async fn a_creation_over_the_limit_never_takes_back_a_group_that_was_handed_on() {
    let (env, olive, g, gated, held, create) = taking_back().await;
    let mia = local(&env, "mia").await;
    join(&env, &g, &mia, "member").await;
    hand_over(&env, &g, &olive, &mia).await;
    resume(&gated, held);
    // It was made, and it stands.
    assert_eq!(done(create).await.unwrap().id.to_string(), g);
    let store = &env.state.groups.store;
    let group = store.group(&g).await.unwrap().expect("the group is gone");
    assert_eq!(group.owner, mia.id());
    assert!(store.member(&g, &olive.id()).await.unwrap().is_some());
}

#[tokio::test]
async fn a_creation_over_the_limit_that_cannot_take_its_group_back_is_an_error() {
    let (env, olive, g, mut gated, mut held, create) = taking_back().await;
    for n in 1..=JUDGEMENTS {
        patch(&env, &olive, &g, json!({"name": format!("N{n}")})).await;
        drop(held);
        if n == JUDGEMENTS {
            break;
        }
        held = gated.held().await;
    }
    // The group stands, over the limit: a refusal would not be true.
    let outcome = done(create).await;
    assert!(
        matches!(outcome, Err(GroupError::Unknown(_))),
        "{outcome:?}"
    );
    let group = env.state.groups.store.group(&g).await.unwrap().unwrap();
    assert_eq!(group.owner, olive.id());
}

#[tokio::test]
async fn a_creation_whose_group_another_deleted_meanwhile_is_refused() {
    let (env, olive, g, gated, held, create) = taking_back().await;
    let groups = &env.state.groups;
    groups.delete_group(&olive.id(), &g).await.unwrap();
    resume(&gated, held);
    forbidden(done(create).await);
}

/// Who was named to the group lists.
#[derive(Default)]
struct Named(Mutex<Vec<(String, Actor)>>);

impl MembershipListener for Named {
    fn membership_changed(&self, group_id: &str, actor: &Actor) {
        let told = (group_id.to_owned(), actor.clone());
        self.0.lock().unwrap().push(told);
    }
}

#[tokio::test]
async fn taking_a_group_back_tells_everyone_in_it() {
    let (env, olive, g, gated, held, create) = taking_back().await;
    let mia = local(&env, "mia").await;
    join(&env, &g, &mia, "member").await;
    create_channel(&env, &olive, &g, json!({"type": "text", "name": "c"})).await;
    let store = &env.state.groups.store;
    let channel = store.channel_ids(&g).await.unwrap().remove(0);
    let named = Arc::new(Named::default());
    gated.groups.on_membership(named.clone());
    let mut changes = gated.groups.subscribe_changes();
    resume(&gated, held);
    forbidden(done(create).await);
    assert_eq!(store.group_owner(&g).await.unwrap(), None);
    let told = named.0.lock().unwrap().clone();
    for who in [&olive, &mia] {
        assert!(told.contains(&(g.clone(), who.id())), "{told:?}");
    }
    let mut announced = Vec::new();
    while let Ok(change) = changes.try_recv() {
        announced.push(change);
    }
    let group_id = g.clone();
    let channel = AccessChange::Channel {
        group_id: g,
        channel_id: channel,
    };
    // The group once it is hidden, then its channel before the purge.
    assert_eq!(announced, [AccessChange::Group { group_id }, channel]);
}

#[tokio::test]
async fn taking_a_group_back_is_done_though_its_purge_fails() {
    let (env, olive, g, mut gated, held, create) = taking_back().await;
    let mia = local(&env, "mia").await;
    join(&env, &g, &mia, "member").await;
    gated.hold(Some(".delete()"));
    drop(held);
    let purge = gated.held().await;
    purge.cut();
    let why = forbidden(done(create).await);
    assert!(why.starts_with("you already own the most groups"), "{why}");
    let store = &env.state.groups.store;
    assert!(!store.group_owner(&g).await.unwrap().unwrap().active);
    let groups = &env.state.groups;
    assert_eq!(groups.sweep(now()).await.unwrap(), 1);
    assert_eq!(store.group_owner(&g).await.unwrap(), None);
    assert!(!owned(&env, &olive).await.contains(&g));
}

#[test]
fn a_known_miss_is_409_and_an_unknown_outcome_503() {
    let status = |e: GroupError| axum::response::IntoResponse::into_response(Problem::from(e));
    let missed = status(GroupError::Conflict("the group kept changing; retry"));
    assert_eq!(missed.status(), StatusCode::CONFLICT);
    let lost = re_ofscp_server::db::DbError::Unavailable("gone".to_owned());
    let unknown = status(GroupError::Unknown(lost));
    assert_eq!(unknown.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unknown.headers()["retry-after"], "1");
}
