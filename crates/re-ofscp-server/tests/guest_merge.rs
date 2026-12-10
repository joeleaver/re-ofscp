//! `POST /api/me/merge` (§4.8.1; docs/decisions/0032) on a real
//! rhypedb-server: a guest folded into an existing account, the target's
//! records winning, moved messages renumbered and their clashing
//! `clientMessageId`s cleared, push subscriptions moving within the bound,
//! and the order of the merge's checks.

mod common;

use axum::http::StatusCode;
use common::follows::{follow, list as follows};
use common::groups::{Party, call, env_with_remotes, join, local, remote};
use common::guests::call_at;
use common::members::roster;
use common::read_markers::{connect, mark, unread};
use common::upgrade::{
    PASSWORD, account, guest_of, handle_of, merge, react, reactions, say, setup, signing_as, stage,
    timeline,
};
use common::{assert_valid, schema};
use re_ofscp_server::db::Ql;
use re_ofscp_server::push::store::SubscriptionStore;
use re_ofscp_server::upgrade::record::Stage;
use re_ofscp_types::Actor;
use serde_json::json;

fn handle(p: &Party) -> &str {
    p.actor.split_once('@').unwrap().0
}

#[tokio::test]
async fn a_merge_folds_the_guest_into_the_target_whose_records_win() {
    let (env, alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;

    let m1 = say(&env, &alice, &chan, "m1", None).await;
    let b1 = say(&env, &bob, &chan, "b1", Some("dup")).await;
    mark(&env, &bob, &[(&chan.c, &b1)]).await;
    let g1 = say(&env, &guest, &chan, "g1", Some("dup")).await;
    let g2 = say(&env, &guest, &chan, "g2", Some("mine")).await;
    say(&env, &alice, &chan, "m2", None).await;
    mark(&env, &guest, &[(&chan.c, &g2)]).await;
    react(&env, &bob, &chan, &m1, "a").await;
    react(&env, &guest, &chan, &m1, "a").await;
    react(&env, &guest, &chan, &m1, "b").await;
    assert_eq!(follow(&env, &bob, &chan.c).await.0, StatusCode::CREATED);
    assert_eq!(follow(&env, &guest, &chan.c).await.0, StatusCode::CREATED);
    // Before: g1, g2 and m2 are unread for bob.
    assert_eq!(unread(&env, &bob, &chan.c).await, 3);
    let mut live = connect(&env, &guest).await;

    let (s, r) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["actor"], json!("bob@providera.com"));
    assert_eq!(r["keyId"], json!(guest.key_id));
    assert_valid(&schema("user-profile.json"), &r["profile"]);
    // The target's own profile is not changed.
    assert_eq!(r["profile"]["displayName"], json!("Full Account"), "{r}");
    assert_eq!(live.closed().await.0, 4003);

    // The guest's device signs as bob; the guest is gone.
    let device = signing_as(&guest, "bob@providera.com");
    let (s, me) = call(&env, Some(&device), "GET", "/api/me", None).await;
    assert_eq!(
        (s, &me["profile"]["handle"]),
        (StatusCode::OK, &json!("bob")),
        "{me}"
    );
    assert_eq!(
        call(&env, Some(&guest), "GET", "/api/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let store = &env.state.accounts.store;
    assert!(store.find_user(handle(&guest)).await.unwrap().is_none());
    assert_eq!(stage(&env, handle(&guest)).await, Some(Stage::Settling));

    // bob's membership won (role `member`), and the guest's is gone.
    let members = roster(&env, &alice, &chan.g).await;
    assert!(
        members.contains(&("bob@providera.com".to_owned(), "member".to_owned())),
        "{members:?}"
    );
    assert!(
        !members.iter().any(|(a, _)| a == &guest.actor),
        "{members:?}"
    );
    // Messages are never dropped: both moved, the clashing
    // `clientMessageId` cleared, the other kept.
    let messages = timeline(&env, &chan).await;
    let bob_actor = "bob@providera.com".to_owned();
    assert!(
        messages.contains(&(b1.clone(), bob_actor.clone(), Some("dup".to_owned()))),
        "{messages:?}"
    );
    assert!(
        messages.contains(&(g1.clone(), bob_actor.clone(), None)),
        "{messages:?}"
    );
    assert!(
        messages.contains(&(g2.clone(), bob_actor.clone(), Some("mine".to_owned()))),
        "{messages:?}"
    );
    // The same reaction once; the other moved.
    assert_eq!(
        reactions(&env, &chan, &m1).await,
        [
            (bob_actor.clone(), "a".to_owned()),
            (bob_actor.clone(), "b".to_owned())
        ]
    );
    assert_eq!(follows(&env, &bob).await.len(), 1);
    // bob's marker won, and counts the guest's messages as bob's own: only
    // m2 is unread now.
    assert_eq!(unread(&env, &bob, &chan.c).await, 1);
}

#[tokio::test]
async fn the_merge_checks_come_in_the_spec_order() {
    let mallory = remote("mallory", "providerb.com");
    let env = env_with_remotes(&[&mallory]).await;
    let alice = local(&env, "alice").await;
    let posting = json!({"name": "G", "tier": "public"});
    let g = common::groups::id(&common::groups::create_group(&env, &alice, posting).await);
    let guest_token = |g: String| {
        let env = &env;
        let alice = &alice;
        async move {
            let i =
                common::invites::create_invite(env, alice, &g, json!({"grantsGuest": true})).await;
            common::invites::token(&i)
        }
    };
    let (guest, _) = common::guests::provision(&env, &guest_token(g.clone()).await).await;
    let (other_guest, _) = common::guests::provision(&env, &guest_token(g.clone()).await).await;
    let carol = account(&env, "carol").await;

    let (s, p) = merge(&env, &mallory, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    // The caller is not a guest; the target is the caller.
    let (s, p) = merge(&env, &carol, "alice", PASSWORD).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");
    let (s, p) = merge(&env, &guest, handle(&guest), PASSWORD).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");
    // 401, alike, for an unknown handle, an account without a password (a
    // guest) and a wrong password.
    let mut bodies = Vec::new();
    for (h, pw) in [
        ("nobody", PASSWORD),
        (handle(&other_guest), PASSWORD),
        (handle(&other_guest), ""),
        ("carol", "wrong password, quite long"),
        ("Not A Handle", PASSWORD),
    ] {
        let (s, p) = merge(&env, &guest, h, pw).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{h}: {p}");
        bodies.push(p);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "{bodies:?}");
    // Nothing was changed: the guest still signs, and merges.
    assert_eq!(
        call(&env, Some(&guest), "GET", "/api/me", None).await.0,
        StatusCode::OK
    );
    // Five failures spent the guest's merge budget (5, refilled 5 a
    // minute); a minute on, it merges.
    let later = "2026-01-01T12:01:00Z";
    env.clock.set(
        time::OffsetDateTime::parse(later, &time::format_description::well_known::Rfc3339).unwrap(),
    );
    let body = json!({"handle": "carol", "password": PASSWORD});
    let (s, p) = call_at(&env, &guest, "POST", "/api/me/merge", Some(body), later).await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

#[tokio::test]
async fn merging_into_the_groups_owner_ends_the_guests_membership() {
    let env = env_with_remotes(&[]).await;
    // olive, who has a password, owns the group the guest was invited to.
    let olive = account(&env, "olive").await;
    let (chan, guest) = guest_of(&env, &olive).await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "olive", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    // The owner's standing wins: no guest row is left beside it.
    let members = roster(&env, &olive, &chan.g).await;
    assert_eq!(
        members,
        [("olive@providera.com".to_owned(), "owner".to_owned())]
    );
    // The guest's message is olive's now.
    let messages = timeline(&env, &chan).await;
    assert_eq!(messages, [(g1, "olive@providera.com".to_owned(), None)]);
}

/// Seed a push subscription of `owner`'s straight to the database,
/// registered at `at` (unix milliseconds) with the device key `key_id`.
async fn seed_subscription(
    env: &common::groups::Env,
    owner: &str,
    n: usize,
    at: i64,
    key_id: &str,
) {
    let q = Ql::new("PushSubscription.create({ key: ")
        .str(&format!("key-{owner}-{n}"))
        .raw(", id: ")
        .str(&format!("psh_{n}_{}", owner.len()))
        .raw(", owner: ")
        .actor(owner)
        .raw(", endpoint: ")
        .str(&format!("https://push.example/{owner}/{n}"))
        .raw(", p256dh: \"x\", auth: \"y\", vapid: \"v\", key_id: ")
        .str(key_id)
        .raw(", rev: ")
        .str(&format!("rev_{owner}_{n}"))
        .raw(", failures: 0, skip_until: 0, updated_at: ")
        .int(at)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

#[tokio::test]
async fn push_subscriptions_move_with_the_key_and_the_oldest_give_way() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    // bob holds six, the guest three: nine is over the bound of eight.
    for n in 0..6 {
        seed_subscription(&env, &bob.actor, n, 1_000 + n as i64 * 10, &bob.key_id).await;
    }
    for n in 0..3 {
        seed_subscription(
            &env,
            &guest.actor,
            10 + n,
            1_005 + n as i64 * 10,
            &guest.key_id,
        )
        .await;
    }
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let store = SubscriptionStore::new(env.state.db.clone());
    let bob_actor = Actor::parse_canonical(&bob.actor).unwrap();
    let kept = store.of(&bob_actor).await.unwrap();
    assert_eq!(kept.len(), 8);
    // The least recently registered (bob's first, at 1000) gave way; the
    // guest's kept their device key.
    assert!(
        !kept
            .iter()
            .any(|s| s.id == format!("psh_0_{}", bob.actor.len()))
    );
    let moved: Vec<_> = kept.iter().filter(|s| s.key_id == guest.key_id).collect();
    assert_eq!(moved.len(), 3);
    let guest_actor = Actor::parse_canonical(&guest.actor).unwrap();
    assert!(store.of(&guest_actor).await.unwrap().is_empty());
}

#[tokio::test]
async fn an_expired_guest_not_yet_revoked_may_still_merge() {
    // §4.8.1, lost-conn/ofscp#69: expiry alone is no refusal; only
    // revocation stops an upgrade, a merge as much as a claim.
    let (env, _alice, _chan, guest) = setup().await;
    account(&env, "bob").await;
    let later = "2026-02-01T12:00:00Z";
    let at =
        time::OffsetDateTime::parse(later, &time::format_description::well_known::Rfc3339).unwrap();
    env.clock.set(at);
    let expires = env
        .state
        .accounts
        .store
        .find_user(handle_of(&guest))
        .await
        .unwrap()
        .and_then(|u| u.guest)
        .and_then(|g| g.expires_at)
        .unwrap();
    assert!(expires <= at.unix_timestamp(), "the guest has expired");

    let body = json!({"handle": "bob", "password": PASSWORD});
    let (s, r) = call_at(&env, &guest, "POST", "/api/me/merge", Some(body), later).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["actor"], json!("bob@providera.com"), "{r}");
    // The guest is gone: its device now signs as bob.
    assert!(
        env.state
            .accounts
            .store
            .find_user(handle_of(&guest))
            .await
            .unwrap()
            .is_none()
    );
}
