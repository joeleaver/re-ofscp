//! Guest claim and merge (§4.8.1; docs/decisions/0030, 0032) of the
//! relations between users, on a real rhypedb-server: blocks, contact
//! pairs and DM preferences, each with its own clash rule, and a guest
//! owner's group, re-keyed through the group store's own writes.

mod common;

use axum::http::StatusCode;
use common::contacts::actor;
use common::groups::{Env, Party, call, join};
use common::harness::SIGNED_AT;
use common::members::members;
use common::upgrade::{PASSWORD, account, account_invite, claim, guest_of, merge, setup};
use ofscp_core::wire::{SetDmAllow, SetDmOthers};
use re_ofscp_server::blocks::store::BlockStore;
use re_ofscp_server::contacts::store::{Created, PairStore, StoredPair, state};
use re_ofscp_server::db::Ql;
use re_ofscp_server::privacy::dm_prefs::DmPreferences;
use re_ofscp_types::Actor;
use serde::Deserialize;
use serde_json::json;

fn now() -> i64 {
    SIGNED_AT.unix_timestamp()
}

fn id(p: &Party) -> Actor {
    actor(&p.actor)
}

/// `owner` blocks `blocked`, straight in the store.
async fn block(env: &Env, owner: &Actor, blocked: &Actor) {
    let store = BlockStore::new(env.state.db.clone());
    store.create(owner, blocked, now()).await.unwrap();
}

/// Who `owner` blocks, sorted.
async fn blocked_by(env: &Env, owner: &Actor) -> Vec<String> {
    let store = BlockStore::new(env.state.db.clone());
    let mut v: Vec<String> = store
        .list(owner, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.blocked)
        .collect();
    v.sort();
    v
}

/// Who blocks `blocked`, sorted.
async fn blocking(env: &Env, blocked: &Actor) -> Vec<String> {
    let store = BlockStore::new(env.state.db.clone());
    let mut v: Vec<String> = store
        .blocking(blocked, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.owner)
        .collect();
    v.sort();
    v
}

/// A pending request of `asker` to `asked`, accepted when `accepted`.
async fn pair(env: &Env, asker: &Actor, asked: &Actor, accepted: bool) {
    let store = PairStore::new(env.state.db.clone());
    let Created::Written(row) = store.create(asker, asked, now()).await.unwrap() else {
        panic!("{asker} and {asker} have a row already");
    };
    if accepted {
        store.accept(&row, now()).await.unwrap().unwrap();
    }
}

async fn pair_of(env: &Env, x: &Actor, y: &Actor) -> Option<StoredPair> {
    PairStore::new(env.state.db.clone())
        .get(x, y)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_merge_carries_every_block_and_drops_the_ones_between_the_two() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let (g, t) = (id(&guest), id(&bob));
    let x = actor("xavier@providerb.com");
    let y = actor("yolanda@providerb.com");
    let carol = account(&env, "carol").await;
    let dave = account(&env, "dave").await;
    // The guest's own blocks: one of bob (dropped), one bob shares, one new.
    block(&env, &g, &t).await;
    block(&env, &g, &x).await;
    block(&env, &g, &y).await;
    block(&env, &t, &y).await;
    // Blocks of the guest: bob's (dropped), carol's (carried), and dave's,
    // who blocks bob already (one kept).
    block(&env, &t, &g).await;
    block(&env, &id(&carol), &g).await;
    block(&env, &id(&dave), &g).await;
    block(&env, &id(&dave), &t).await;
    // bob and xavier are contacts, and carol asked bob: the moved blocks
    // end both, as blocking does.
    pair(&env, &t, &x, true).await;
    pair(&env, &id(&carol), &t, false).await;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    assert_eq!(blocked_by(&env, &t).await, [x.to_string(), y.to_string()]);
    assert!(blocked_by(&env, &g).await.is_empty());
    assert_eq!(
        blocking(&env, &t).await,
        [carol.actor.clone(), dave.actor.clone()]
    );
    assert!(blocking(&env, &g).await.is_empty());
    assert_eq!(pair_of(&env, &t, &x).await, None);
    assert_eq!(pair_of(&env, &id(&carol), &t).await, None);
}

#[tokio::test]
async fn a_merge_moves_contacts_without_ever_making_one_of_a_request() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let (g, t) = (id(&guest), id(&bob));
    let x = actor("xavier@providerb.com");
    let y = actor("yolanda@providerb.com");
    let z = actor("zed@providerb.com");
    let w = actor("wanda@providerb.com");
    // A pair of the guest and bob: dropped.
    pair(&env, &g, &t, true).await;
    // The guest is xavier's contact, bob only asked him: bob's request
    // wins and stays a request.
    pair(&env, &g, &x, true).await;
    pair(&env, &t, &x, false).await;
    // The guest asked yolanda, and wanda asked the guest: moved as they
    // are, in their directions.
    pair(&env, &g, &y, false).await;
    pair(&env, &w, &g, false).await;
    // bob blocks zed: the guest's contact with him is dropped.
    pair(&env, &g, &z, true).await;
    block(&env, &t, &z).await;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let tx = pair_of(&env, &t, &x).await.unwrap();
    assert_eq!(
        (tx.state.as_str(), tx.requester.as_str()),
        (state::PENDING, bob.actor.as_str())
    );
    let ty = pair_of(&env, &t, &y).await.unwrap();
    assert_eq!(
        (ty.state.as_str(), ty.requester.as_str()),
        (state::PENDING, bob.actor.as_str())
    );
    let tw = pair_of(&env, &t, &w).await.unwrap();
    let wanda = w.to_string();
    assert_eq!(
        (tw.state.as_str(), tw.requester.as_str()),
        (state::PENDING, wanda.as_str())
    );
    // The key is the two sorted again.
    let (lo, hi) = if bob.actor < wanda {
        (&bob.actor, &wanda)
    } else {
        (&wanda, &bob.actor)
    };
    assert_eq!(tw.key, format!("{lo} {hi}"));
    assert_eq!(pair_of(&env, &t, &z).await, None);
    assert!(
        PairStore::new(env.state.db.clone())
            .of(&g, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

fn prefs(allow: SetDmAllow, others: SetDmOthers) -> DmPreferences {
    DmPreferences { allow, others }
}

#[tokio::test]
async fn dm_preferences_are_the_targets_on_a_merge_and_renamed_on_a_claim() {
    let (env, alice, _chan, guest) = setup().await;
    let settings = &env.state.dm_settings;
    let bob = account(&env, "bob").await;
    let mine = prefs(SetDmAllow::Contacts, SetDmOthers::Refuse);
    let theirs = prefs(SetDmAllow::Nobody, SetDmOthers::Requests);
    settings.put(&id(&guest), mine, now()).await.unwrap();
    settings.put(&id(&bob), theirs, now()).await.unwrap();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(settings.get(&id(&bob)).await.unwrap(), theirs);
    assert_eq!(
        settings.get(&id(&guest)).await.unwrap(),
        DmPreferences::default()
    );

    // A claim keeps the guest's as the new account's.
    let (_chan, other) = common::upgrade::guest_of(&env, &alice).await;
    settings.put(&id(&other), mine, now()).await.unwrap();
    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, p) = claim(&env, &other, body).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let ada = actor("ada@providera.com");
    assert_eq!(settings.get(&ada).await.unwrap(), mine);
    assert_eq!(
        settings.get(&id(&other)).await.unwrap(),
        DmPreferences::default()
    );
}

#[derive(Deserialize)]
struct OwnerRow {
    owner: String,
    #[serde(default)]
    owner_display_name: Option<String>,
    revision: i64,
}

async fn owner_of(env: &Env, group: &str) -> OwnerRow {
    let q = Ql::new("Group.filter(.group_id == ").str(group).raw(")");
    let rows = env.state.db.fetch::<OwnerRow>(&q).await.unwrap();
    rows.into_iter().next().unwrap().data
}

#[tokio::test]
async fn a_guest_owner_brings_the_group_to_the_target_member() {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    // Data from before guests could not own (decision 0031): the guest owns
    // the group, and bob, a member, has a nickname in it.
    let q = Ql::new("Group.filter(.group_id == ")
        .str(&chan.g)
        .raw(").update({ owner: ")
        .actor(&guest.actor)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
    let q = Ql::new("Membership.filter(.key == ")
        .str(&format!("{} {}", chan.g, bob.actor))
        .raw(").update({ display_name_override: \"Bobby\" })");
    env.state.db.execute(&q).await.unwrap();
    let before = owner_of(&env, &chan.g).await.revision;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // bob owns it, with his nickname, as the group's next revision.
    let row = owner_of(&env, &chan.g).await;
    assert_eq!(row.owner, bob.actor);
    assert_eq!(row.owner_display_name.as_deref(), Some("Bobby"));
    assert!(row.revision > before, "{} > {before}", row.revision);
    // One owner, listed once; the guest is gone.
    let device = common::upgrade::signing_as(&guest, &bob.actor);
    let (s, page) = members(&env, Some(&device), &chan.g, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let items = page["items"].as_array().unwrap();
    let owners: Vec<_> = items
        .iter()
        .filter(|m| m["role"] == json!("owner"))
        .collect();
    assert_eq!(owners.len(), 1, "{page}");
    assert_eq!(owners[0]["user"], json!(bob.actor));
    assert_eq!(owners[0]["displayNameOverride"], json!("Bobby"));
    assert!(
        !items.iter().any(|m| m["user"] == json!(guest.actor)),
        "{page}"
    );
}

/// `by`'s privacy lists, as stored (`GET /api/me/privacy`).
async fn lists_of(env: &Env, by: &Party) -> (Vec<String>, Vec<String>) {
    let (s, p) = call(env, Some(by), "GET", "/api/me/privacy", None).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let list = |k: &str| serde_json::from_value::<Vec<String>>(p[k].clone()).unwrap();
    (list("allowList"), list("denyList"))
}

/// A third party's privacy lists naming the merged guest and another
/// guest: the merged one becomes the target, the other stays a guest. The re-keying write stores that other guest again, so it
/// declares it, as every write of a list naming a guest does
/// (`db::declared`); a debug build refuses the write otherwise.
#[tokio::test]
async fn privacy_lists_naming_another_guest_are_re_keyed_for_the_merged_one_only() {
    let (env, alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let (_chan2, other) = guest_of(&env, &alice).await;
    let body = json!({"allowList": [other.actor], "denyList": [guest.actor]});
    let (s, p) = call(&env, Some(&alice), "PUT", "/api/me/privacy", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let (allow, deny) = lists_of(&env, &alice).await;
    assert_eq!(allow, std::slice::from_ref(&other.actor));
    assert_eq!(deny, std::slice::from_ref(&bob.actor));
}
