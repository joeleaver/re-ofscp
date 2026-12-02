//! The group list's bounds and its federation-policy gate (spec §5.7 *My
//! groups*; docs/decisions/0018), on a real rhypedb-server: joins past
//! `MAX_MEMBERSHIPS_PER_ACTOR` are refused, a list over any bound is a
//! `500` rather than a partial list, and only remote pointers wait for the
//! federation policy.

mod common;

use axum::http::StatusCode;
use common::accounts::{EnvOptions, env_with};
use common::gated::Gated;
use common::groups::{Env, call, create_group, env_with_remotes, group_body, id, local};
use common::harness::SIGNED_AT;
use common::my_groups::{hosted, put, uris};
use common::ws::denying;
use futures_util::stream::{self, StreamExt};
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_server::groups::model::new_group;
use re_ofscp_server::groups::{MAX_GROUPS_PER_OWNER, MAX_MEMBERSHIPS_PER_ACTOR};
use re_ofscp_server::my_groups::MAX_POINTERS_PER_ACTOR;
use re_ofscp_server::my_groups::store::PointerStore;
use re_ofscp_types::{Actor, Authority};
use serde_json::{Value, json};

fn assert_problem(status: StatusCode, body: &Value, want: StatusCode, code: &str) {
    assert_eq!(status, want, "{body}");
    assert_eq!(body["errorCode"], code, "{body}");
}

/// Write `n` active memberships of `who` in groups `fake_{i}` straight to
/// the database: the count, not the groups, is what is limited.
async fn memberships(env: &Env, who: &Actor, n: usize) {
    let actor = who.to_string();
    let now = SIGNED_AT.unix_timestamp();
    stream::iter(0..n)
        .for_each_concurrent(16, |i| {
            let actor = actor.clone();
            async move {
                let group = format!("grp_fake{i}");
                let q = Ql::new("Membership.create({ key: ")
                    .str(&format!("{group} {actor}"))
                    .raw(", group_id: ")
                    .str(&group)
                    .raw(", actor: ")
                    .str(&actor)
                    .raw(", role: \"member\", status: \"active\", joined_at: ")
                    .unix_seconds(now)
                    .raw(" })");
                env.state.db.execute(&q).await.unwrap();
            }
        })
        .await;
}

async fn list_status(env: &Env, by: &common::groups::Party) -> (StatusCode, Value) {
    call(env, Some(by), "GET", "/api/me/groups", None).await
}

#[tokio::test]
async fn a_join_beyond_the_membership_limit_is_refused() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let gid = id(&create_group(&env, &alice, group_body("Home", "public")).await);
    let other = id(&create_group(&env, &alice, group_body("Other", "public")).await);
    let now = SIGNED_AT.unix_timestamp();
    let groups = &env.state.groups;
    assert!(
        groups
            .add_member(&other, &bob.id(), "member", now)
            .await
            .unwrap()
    );
    memberships(&env, &bob.id(), MAX_MEMBERSHIPS_PER_ACTOR - 1).await;

    let err = groups
        .add_member(&gid, &bob.id(), "member", now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, re_ofscp_server::groups::ops::GroupError::Forbidden(_)),
        "{err:?}"
    );
    assert_eq!(groups.store.role_of(&gid, &bob.id()).await.unwrap(), None);
    // An existing membership is still one, at the limit.
    assert!(
        !groups
            .add_member(&other, &bob.id(), "member", now)
            .await
            .unwrap()
    );
    // The list is whole at the limit.
    let (s, body) = list_status(&env, &bob).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body["groups"],
        json!([{
            "group": hosted(&other),
            "role": "member",
            "updatedAt": body["groups"][0]["updatedAt"],
        }])
    );
    // Leaving one makes room.
    groups.remove_member(&other, &bob.id()).await.unwrap();
    assert!(
        groups
            .add_member(&gid, &bob.id(), "member", now)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_list_over_the_membership_limit_is_500_not_partial() {
    let env = env_with_remotes(&[]).await;
    let bob = local(&env, "bob").await;
    memberships(&env, &bob.id(), MAX_MEMBERSHIPS_PER_ACTOR + 1).await;
    let (s, b) = list_status(&env, &bob).await;
    assert_problem(s, &b, StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
}

#[tokio::test]
async fn a_stray_row_in_an_owned_group_does_not_count_against_the_limit() {
    let env = env_with_remotes(&[]).await;
    let bob = local(&env, "bob").await;
    let own = id(&create_group(&env, &bob, group_body("Own", "public")).await);
    // A row an interrupted ownership transfer leaves for the owner
    // (docs/decisions/0020): not a membership.
    let q = Ql::new("Membership.create({ key: ")
        .str(&format!("{own} {}", bob.id()))
        .raw(", group_id: ")
        .str(&own)
        .raw(", actor: ")
        .str(&bob.id().to_string())
        .raw(", role: \"admin\", status: \"active\", joined_at: ")
        .unix_seconds(SIGNED_AT.unix_timestamp())
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
    memberships(&env, &bob.id(), MAX_MEMBERSHIPS_PER_ACTOR).await;
    // The fake groups do not exist, so the owned one is all that is listed.
    let (s, body) = list_status(&env, &bob).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["groups"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["groups"][0]["group"], hosted(&own));
    assert_eq!(body["groups"][0]["role"], "owner");
}

#[tokio::test]
async fn a_list_over_the_owned_group_limit_is_500_not_partial() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let now = SIGNED_AT.unix_timestamp();
    let store = &env.state.groups.store;
    for i in 0..=MAX_GROUPS_PER_OWNER {
        let req = serde_json::from_value(group_body(&format!("G{i}"), "public")).unwrap();
        let fields = new_group(req).unwrap();
        store.create_group(&alice.id(), &fields, now).await.unwrap();
    }
    let (s, b) = list_status(&env, &alice).await;
    assert_problem(s, &b, StatusCode::INTERNAL_SERVER_ERROR, "internal_error");
}

/// Record `n` pointers for `who`, named by [`pointer`], past any limit.
async fn pointers(env: &Env, who: &Actor, n: usize) {
    let store = PointerStore::new(env.state.db.clone());
    let now = SIGNED_AT.unix_timestamp();
    stream::iter(0..n)
        .for_each_concurrent(16, |i| {
            let store = &store;
            async move {
                let uri = pointer(i);
                store.create(who, &uri, Some("old"), now).await.unwrap();
            }
        })
        .await;
}

fn pointer(i: usize) -> String {
    format!("https://b.example/api/groups/g{i}")
}

/// A user over the limit, as if it had been lowered (lost-conn/ofscp#56):
/// every pointer is listed, one that exists can be changed, and only a new
/// one is refused, after every other check.
#[tokio::test]
async fn over_the_pointer_limit_only_new_pointers_are_refused() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let gid = id(&create_group(&env, &alice, group_body("Home", "public")).await);
    let n = MAX_POINTERS_PER_ACTOR + 5;
    pointers(&env, &alice.id(), n).await;
    let role = |r: &str| Some(json!({ "role": r }));

    let (s, b) = put(&env, &alice, &pointer(3), role("new")).await;
    assert_eq!((s, &b["role"]), (StatusCode::OK, &json!("new")), "{b}");
    let (s, b) = put(&env, &alice, &pointer(4), None).await;
    assert_eq!((s, &b["role"]), (StatusCode::OK, &json!("old")), "{b}");
    let (s, b) = put(&env, &alice, &hosted(&gid), role("x")).await;
    assert_eq!((s, &b["role"]), (StatusCode::OK, &json!("owner")), "{b}");

    let new = "https://c.example/api/groups/new";
    let (s, b) = put(&env, &alice, new, None).await;
    assert_problem(s, &b, StatusCode::CONFLICT, "conflict");
    for (bad, body) in [
        ("grp_1", None),
        (new, Some(json!([]))),
        (new, Some(json!({"role": 1}))),
    ] {
        let (s, b) = put(&env, &alice, bad, body).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    let denied = denying(&Authority::parse_canonical("c.example").unwrap());
    env.state.federation.policy().install(denied);
    let (s, b) = put(&env, &alice, new, None).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "federation_denied");

    let (s, body) = list_status(&env, &alice).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let mut want: Vec<String> = (0..n).map(pointer).collect();
    want.push(hosted(&gid));
    want.sort();
    let mut got = uris(body["groups"].as_array().unwrap());
    got.sort();
    assert_eq!(got, want);
}

/// A pointer deleted while the list is being read moves the later ones to
/// earlier places: none of them is left out.
#[tokio::test]
async fn a_pointer_deleted_while_the_list_is_read_hides_no_other() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let n = 1_005;
    pointers(&env, &alice.id(), n).await;
    let mut gated = Gated::new(&env, ".offset(499)").await;
    let (store, who) = (PointerStore::new(gated.db.clone()), alice.id());
    let reading = tokio::spawn(async move { store.all(&who).await });
    let second = gated.held().await;
    let real = PointerStore::new(env.state.db.clone());
    let first = real.list(&alice.id(), 1).await.unwrap();
    real.delete(&alice.id(), &first[0].group).await.unwrap();
    gated.hold(None);
    drop(second);
    let read = reading.await.unwrap().unwrap();
    let mut got: Vec<String> = read.into_iter().map(|p| p.group).collect();
    got.sort();
    let mut want: Vec<String> = (0..n).map(pointer).collect();
    want.retain(|uri| *uri != first[0].group);
    want.sort();
    assert!(got == want, "{} of {}", got.len(), want.len());
}

/// One whose pages never hold still is an error, not a partial list.
#[tokio::test]
async fn a_list_that_never_holds_still_is_an_error() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    pointers(&env, &alice.id(), 520).await;
    let mut gated = Gated::new(&env, ".offset(499)").await;
    let (store, who) = (PointerStore::new(gated.db.clone()), alice.id());
    let reading = tokio::spawn(async move { store.all(&who).await });
    let real = PointerStore::new(env.state.db.clone());
    for _ in 0..5 {
        let second = gated.held().await;
        let first = real.list(&alice.id(), 1).await.unwrap();
        real.delete(&alice.id(), &first[0].group).await.unwrap();
        drop(second);
    }
    let read = reading.await.unwrap();
    assert!(matches!(read, Err(DbError::Contended(_))), "{read:?}");
    assert!(gated.none_held(), "no sixth read");
}

#[tokio::test]
async fn only_remote_puts_wait_for_the_federation_policy() {
    let env = env_with(EnvOptions {
        no_federation: true,
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let gid = id(&create_group(&env, &alice, group_body("Home", "public")).await);

    // A hosted group involves no other provider.
    let (s, own) = put(&env, &alice, &hosted(&gid), None).await;
    assert_eq!(s, StatusCode::OK, "{own}");
    assert_eq!(own["role"], "owner");
    // A remote one is refused until the policy is known.
    let remote = "https://b.example/api/groups/grp_9";
    let (s, b) = put(&env, &alice, remote, None).await;
    assert_problem(
        s,
        &b,
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
    );
    env.state.load_federation().await.unwrap();
    let (s, b) = put(&env, &alice, remote, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}
