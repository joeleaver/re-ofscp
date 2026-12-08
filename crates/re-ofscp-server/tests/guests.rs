//! Guest accounts (spec §4.8, §5.6; docs/decisions/0031) on a real
//! rhypedb-server: provisioning one from a `grantsGuest` invite, the order
//! of its checks, a guest bound to the one group it was invited to, its
//! role kept `guest` on every path in, its expiry and revocation, remote
//! actors never treated as local guests (security requirement 1), and the
//! admin console's view of a guest.

mod common;

use axum::http::{Method, StatusCode};
use common::admin::{call as admin_call, owner};
use common::groups::{
    Env, Party, call, create_group, env_with_remotes, group_body, id, join, local, remote,
};
use common::guests::{call_at, guest_body, provision, provision_http};
use common::harness::new_key;
use common::invites::{create_invite, list_invites, redeem, token};
use common::members::{group_with_policy, join_http, leave, roster, set_role, write_active_row};
use common::{assert_valid, schema};
use re_ofscp_types::{Actor, Authority};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

async fn group(env: &Env, owner: &Party, tier: &str, policy: &str) -> String {
    id(&create_group(env, owner, group_with_policy(tier, policy, json!({}))).await)
}

async fn guest_token(env: &Env, by: &Party, g: &str, extra: Value) -> String {
    let mut body = json!({"grantsGuest": true});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    token(&create_invite(env, by, g, body).await)
}

/// How many active guest accounts exist: every one the sweep would list
/// far in the future (a revoked guest is no longer listed).
async fn guest_accounts(env: &Env) -> usize {
    let far = env.state.verifier.now() + 400 * 86_400;
    let store = &env.state.accounts.store;
    store.expired_guests(far, 100).await.unwrap().len()
}

fn handle(p: &Party) -> &str {
    p.actor.split_once('@').unwrap().0
}

#[tokio::test]
async fn a_guest_invite_provisions_a_guest_member() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "private", "invite").await;
    let t = guest_token(&env, &alice, &g, json!({"maxUses": 2})).await;

    let (guest, r) = provision(&env, &t).await;
    assert!(handle(&guest).starts_with("guest_"), "{r}");
    assert!(guest.actor.ends_with("@providera.com"), "{r}");
    assert_eq!((&r["groupId"], &r["role"]), (&json!(g), &json!("guest")));
    assert_valid(&schema("user-profile.json"), &r["profile"]);
    assert_eq!(r["profile"]["guest"], json!(true), "{r}");
    assert_eq!(r["profile"]["displayName"], json!("Guest Ada"), "{r}");
    // One guest lifetime (30 days by default) from now.
    let expires = r["profile"]["expiresAt"].as_str().unwrap();
    assert!(expires.starts_with("2026-01-31T12:00:00"), "{r}");

    // A member as `guest`; the invite spent a use and says what it grants.
    let members = roster(&env, &alice, &g).await;
    assert!(members.contains(&(guest.actor.clone(), "guest".to_owned())));
    let (_, list) = list_invites(&env, Some(&alice), &g, "").await;
    let inv = &list["items"][0];
    assert_eq!(
        (&inv["grantsGuest"], &inv["uses"]),
        (&json!(true), &json!(1))
    );

    // Its key signs; no password does.
    let (s, me) = call(&env, Some(&guest), "GET", "/api/me", None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    let body = json!({"handle": handle(&guest), "password": ""});
    let (s, _) = call(&env, None, "POST", "/api/auth/login", Some(body)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Others see it as a guest, with its expiry.
    let path = format!("/api/users/{}/profile", handle(&guest));
    let (s, p) = call(&env, Some(&alice), "GET", &path, None).await;
    assert_eq!((s, &p["guest"]), (StatusCode::OK, &json!(true)), "{p}");
    assert_valid(&schema("user-public-profile-response.json"), &p);
    assert_eq!(p["expiresAt"], r["profile"]["expiresAt"], "{p}");
}

#[tokio::test]
async fn provisioning_checks_the_body_then_the_invite() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let adam = local(&env, "adam").await;
    let g = group(&env, &alice, "private", "invite").await;
    join(&env, &g, &adam, "admin").await;
    let t = guest_token(&env, &alice, &g, json!({"maxUses": 1})).await;
    let key = new_key();

    // The body first: a bad one is 400 even for a token that is unknown.
    for bad in [
        json!({}),
        json!({"public_key": "AAAA", "device_name": "d"}),
        json!({"displayName": "a\u{7}b", "public_key": guest_body(&key, "x")["public_key"], "device_name": "d"}),
        json!([]),
    ] {
        let (s, p) = provision_http(&env, "gi_unknown", bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {p}");
    }
    let body = guest_body(&key, "Guest");
    let (s, _) = provision_http(&env, "gi_unknown", body.clone()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // An ordinary invite does not provision guests.
    let plain = token(&create_invite(&env, &alice, &g, json!({})).await);
    let (s, p) = provision_http(&env, &plain, body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    // A guest invite whose creator no longer manages the group is stale.
    let by_adam = guest_token(&env, &adam, &g, json!({})).await;
    assert_eq!(
        set_role(&env, &alice, &g, "adam", "member").await.0,
        StatusCode::OK
    );
    let (s, p) = provision_http(&env, &by_adam, body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    // Its one use spent, the invite is 409; nothing failed made an account.
    provision(&env, &t).await;
    let (s, p) = provision_http(&env, &t, guest_body(&new_key(), "Guest")).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");
    let guests: Vec<_> = roster(&env, &alice, &g)
        .await
        .into_iter()
        .filter(|(_, r)| r == "guest")
        .collect();
    assert_eq!(guests.len(), 1, "{guests:?}");
    assert_eq!(guest_accounts(&env).await, 1, "a refusal left an account");
}

#[tokio::test]
async fn a_guest_joins_only_its_own_group_and_only_as_guest() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "public", "open").await;
    let other = group(&env, &alice, "public", "open").await;
    let t = guest_token(&env, &alice, &g, json!({})).await;
    let (guest, _) = provision(&env, &t).await;

    // Another group, by joining or by invite, and creating one: refused.
    let (s, p) = join_http(&env, &guest, &other, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    let elsewhere = token(&create_invite(&env, &alice, &other, json!({})).await);
    assert_eq!(
        redeem(&env, Some(&guest), &elsewhere).await.0,
        StatusCode::FORBIDDEN
    );
    let body = group_body("Mine", "public");
    let (s, p) = call(&env, Some(&guest), "POST", "/api/groups", Some(body)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");

    // Its own group again, after leaving: as `guest`, by join and by an
    // ordinary `member` invite alike.
    assert_eq!(leave(&env, &guest, &g).await, StatusCode::NO_CONTENT);
    let (s, m) = join_http(&env, &guest, &g, None).await;
    assert_eq!(
        (s, &m["role"]),
        (StatusCode::CREATED, &json!("guest")),
        "{m}"
    );
    assert_eq!(leave(&env, &guest, &g).await, StatusCode::NO_CONTENT);
    let member_invite = token(&create_invite(&env, &alice, &g, json!({"role": "admin"})).await);
    let (s, r) = redeem(&env, Some(&guest), &member_invite).await;
    assert_eq!((s, &r["role"]), (StatusCode::OK, &json!("guest")), "{r}");

    // No role change lifts it, and ownership never passes to it.
    let h = handle(&guest).to_owned();
    for role in ["member", "admin", "wizard", "owner"] {
        let (s, p) = set_role(&env, &alice, &g, &h, role).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{role}: {p}");
    }
    let (s, m) = set_role(&env, &alice, &g, &h, "guest").await;
    assert_eq!((s, &m["role"]), (StatusCode::OK, &json!("guest")), "{m}");
}

#[tokio::test]
async fn an_approved_request_from_a_guest_admits_a_guest() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "public", "request").await;
    let t = guest_token(&env, &alice, &g, json!({})).await;
    let (guest, _) = provision(&env, &t).await;
    assert_eq!(leave(&env, &guest, &g).await, StatusCode::NO_CONTENT);

    let (s, asked) = join_http(&env, &guest, &g, None).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{asked}");
    let approve = format!("/api/groups/{g}/requests/{}/approve", id(&asked));
    let (s, m) = call(&env, Some(&alice), "POST", &approve, None).await;
    assert_eq!((s, &m["role"]), (StatusCode::OK, &json!("guest")), "{m}");
}

#[tokio::test]
async fn an_approval_refuses_an_expired_guest_unless_already_a_member() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "public", "request").await;
    let (out, _) = provision(&env, &guest_token(&env, &alice, &g, json!({})).await).await;
    let (back, _) = provision(&env, &guest_token(&env, &alice, &g, json!({})).await).await;
    // Both leave and ask to come back; `back` is a member again while its
    // request waits (a race: a redemption or join would clear the request,
    // so the membership row is written directly).
    let mut asked = Vec::new();
    for who in [&out, &back] {
        assert_eq!(leave(&env, who, &g).await, StatusCode::NO_CONTENT);
        let (s, r) = join_http(&env, who, &g, None).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{r}");
        asked.push(format!("/api/groups/{g}/requests/{}/approve", id(&r)));
    }
    write_active_row(&env, &g, &back.id(), "guest", env.state.verifier.now()).await;

    // Both expire, unrevoked.
    let later = "2026-02-01T12:00:00Z";
    env.clock
        .set(time::OffsetDateTime::parse(later, &Rfc3339).unwrap());
    // Not a member: refused, and its request kept.
    let (s, p) = call_at(&env, &alice, "POST", &asked[0], None, later).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    let requests = format!("/api/groups/{g}/requests");
    let (_, list) = call_at(&env, &alice, "GET", &requests, None, later).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 2, "{list}");
    // A member: answered as it is, its request gone.
    let (s, m) = call_at(&env, &alice, "POST", &asked[1], None, later).await;
    assert_eq!((s, &m["role"]), (StatusCode::OK, &json!("guest")), "{m}");
    assert_eq!(m["user"], json!(back.actor), "{m}");
    let (_, list) = call_at(&env, &alice, "GET", &requests, None, later).await;
    assert_eq!(list["items"].as_array().unwrap().len(), 1, "{list}");
}

#[tokio::test]
async fn an_expired_guest_joins_nothing_and_is_revoked() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "public", "open").await;
    let t = guest_token(&env, &alice, &g, json!({})).await;
    let (guest, _) = provision(&env, &t).await;
    let (keeper, _) = provision(&env, &guest_token(&env, &alice, &g, json!({})).await).await;
    assert_eq!(leave(&env, &guest, &g).await, StatusCode::NO_CONTENT);

    // Thirty-one days on: not yet swept, its key still signs, but it joins
    // nothing, not even its own group.
    let later = "2026-02-01T12:00:00Z";
    env.clock
        .set(time::OffsetDateTime::parse(later, &Rfc3339).unwrap());
    let path = format!("/api/groups/{g}/join");
    let (s, p) = call_at(&env, &guest, "POST", &path, None, later).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");

    // The sweep disables both; then neither signs.
    let now = env.state.verifier.now();
    assert_eq!(
        env.state.accounts.revoke_expired_guests(now).await.unwrap(),
        2
    );
    for who in [&guest, &keeper] {
        let (s, _) = call_at(&env, who, "GET", "/api/me", None, later).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{}", who.actor);
    }
    assert_eq!(
        env.state.accounts.revoke_expired_guests(now).await.unwrap(),
        0
    );
}

#[tokio::test]
async fn a_remote_actor_is_never_a_local_guest() {
    let bob = remote("guest_0123456789abcdef", "providerb.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "public", "open").await;
    let t = guest_token(&env, &alice, &g, json!({})).await;
    let (local_guest, _) = provision(&env, &t).await;
    assert_ne!(local_guest.actor, bob.actor);

    // A remote actor joins as an ordinary member, whatever its handle.
    let (s, m) = join_http(&env, &bob, &g, None).await;
    assert_eq!(
        (s, &m["role"]),
        (StatusCode::CREATED, &json!("member")),
        "{m}"
    );

    // The account store's seam (contacts and DMs refuse guests by it).
    let store = &env.state.accounts.store;
    let home = Authority::parse_canonical("providera.com").unwrap();
    assert!(
        store
            .is_local_guest(&local_guest.id(), &home)
            .await
            .unwrap()
    );
    assert!(!store.is_local_guest(&bob.id(), &home).await.unwrap());
    assert!(!store.is_local_guest(&alice.id(), &home).await.unwrap());
    let unknown = Actor::parse_canonical("guest_ffffffffffffffff@providera.com").unwrap();
    assert!(!store.is_local_guest(&unknown, &home).await.unwrap());
}

#[tokio::test]
async fn the_admin_console_shows_a_guest() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "public", "open").await;
    let (guest, _) = provision(&env, &guest_token(&env, &alice, &g, json!({})).await).await;
    let root = owner(&env).await;

    let path = format!("/api/admin/accounts/{}", handle(&guest));
    let res = admin_call(&env, Method::GET, &path, None, &root).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.json);
    assert_eq!(res.json["guest"]["groupId"], json!(g), "{}", res.json);
    let expires = res.json["guest"]["expiresAt"].as_str().unwrap();
    assert!(expires.starts_with("2026-01-31T12:00:00"), "{}", res.json);
    // An ordinary account carries no guest field.
    let res = admin_call(&env, Method::GET, "/api/admin/accounts/alice", None, &root).await;
    assert!(res.json.get("guest").is_none(), "{}", res.json);
}

#[tokio::test]
async fn two_guests_racing_for_the_last_use_get_one_account() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let g = group(&env, &alice, "private", "invite").await;
    let t = guest_token(&env, &alice, &g, json!({"maxUses": 1})).await;

    // An absent `algorithm` is no mismatch (§5.6).
    let mut quiet = guest_body(&new_key(), "Guest B");
    quiet.as_object_mut().unwrap().remove("algorithm");
    let (a, b) = tokio::join!(
        provision_http(&env, &t, guest_body(&new_key(), "Guest A")),
        provision_http(&env, &t, quiet),
    );
    let mut codes = [a.0, b.0];
    codes.sort();
    assert_eq!(
        codes,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "{} / {}",
        a.1,
        b.1
    );
    let guests = roster(&env, &alice, &g)
        .await
        .into_iter()
        .filter(|(_, r)| r == "guest")
        .count();
    assert_eq!(guests, 1);
    // The refused one left no account behind.
    assert_eq!(guest_accounts(&env).await, 1);
}
