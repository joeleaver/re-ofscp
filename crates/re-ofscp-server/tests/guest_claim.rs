//! `POST /api/me/claim` (§4.8.1; docs/decisions/0032) on a real
//! rhypedb-server: a guest becomes a full account with its records,
//! device key and connections handled, the order of the claim's checks,
//! the expired-guest seam, and an upgrade resumed after a crash.

mod common;

use axum::http::StatusCode;
use common::accounts::{EnvOptions, env_with, login};
use common::follows::{follow, list as follows};
use common::groups::{Env, Party, call, env_with_remotes, local, remote};
use common::guests::call_at;
use common::members::roster;
use common::notifications::{prefs, set as set_pref};
use common::read_markers::{connect, mark, scopes};
use common::upgrade::{
    PASSWORD, account_invite, claim, react, reactions, say, setup, signing_as, stage, timeline,
};
use common::{assert_valid, schema};
use re_ofscp_server::upgrade::record::{self, Kind, Record, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades};
use serde_json::{Value, json};

fn body(handle: &str, invite: &str) -> Value {
    json!({"handle": handle, "password": PASSWORD, "inviteToken": invite})
}

fn handle(p: &Party) -> &str {
    p.actor.split_once('@').unwrap().0
}

#[tokio::test]
async fn a_claim_turns_the_guest_into_a_full_account_with_its_records() {
    let (env, alice, chan, guest) = setup().await;
    let m = say(&env, &alice, &chan, "hello", None).await;
    let g1 = say(&env, &guest, &chan, "hi", Some("cm-1")).await;
    react(&env, &guest, &chan, &m, "a").await;
    assert_eq!(follow(&env, &guest, &chan.c).await.0, StatusCode::CREATED);
    mark(&env, &guest, &[(&chan.c, &g1)]).await;
    set_pref(&env, &guest, "channel", &chan.c, "all").await;
    let mut live = connect(&env, &guest).await;

    let invite = account_invite(&env).await;
    let mut req = body("ada", &invite);
    req["displayName"] = json!("Ada L");
    let (s, r) = claim(&env, &guest, req).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["actor"], json!("ada@providera.com"));
    assert_eq!(r["keyId"], json!(guest.key_id));
    assert_valid(&schema("user-profile.json"), &r["profile"]);
    assert_eq!(r["profile"]["displayName"], json!("Ada L"), "{r}");
    assert_ne!(r["profile"]["guest"], json!(true), "{r}");

    // The guest's connections close with 4003; its actor no longer signs,
    // and the same device key signs as the new account.
    assert_eq!(live.closed().await.0, 4003);
    let ada = signing_as(&guest, "ada@providera.com");
    assert_eq!(
        call(&env, Some(&guest), "GET", "/api/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, me) = call(&env, Some(&ada), "GET", "/api/me", None).await;
    assert_eq!(
        (s, &me["profile"]["handle"]),
        (StatusCode::OK, &json!("ada")),
        "{me}"
    );
    // And the password logs in.
    assert_eq!(
        login(&env, "ada", PASSWORD, "10.9.0.1").await.0,
        StatusCode::OK
    );

    // Every record names the new actor; memberships keep role `guest`.
    let members = roster(&env, &alice, &chan.g).await;
    assert!(
        members.contains(&("ada@providera.com".to_owned(), "guest".to_owned())),
        "{members:?}"
    );
    assert!(
        !members.iter().any(|(a, _)| a == &guest.actor),
        "{members:?}"
    );
    let messages = timeline(&env, &chan).await;
    assert!(
        messages.contains(&(
            g1.clone(),
            "ada@providera.com".to_owned(),
            Some("cm-1".to_owned())
        )),
        "{messages:?}"
    );
    assert_eq!(
        reactions(&env, &chan, &m).await,
        [("ada@providera.com".to_owned(), "a".to_owned())]
    );
    assert_eq!(follows(&env, &ada).await.len(), 1);
    let read = scopes(&env, &ada).await;
    assert!(
        read.iter()
            .any(|s| s["scopeId"] == json!(chan.c) && s["lastReadMessageId"] == json!(g1)),
        "{read:?}"
    );
    assert_eq!(prefs(&env, &ada).await.len(), 1);

    // The guest account is gone, and nothing is left in flight.
    let store = &env.state.accounts.store;
    assert!(store.find_user(handle(&guest)).await.unwrap().is_none());
    assert_eq!(stage(&env, handle(&guest)).await, Some(Stage::Settling));
}

#[tokio::test]
async fn the_claim_checks_come_in_the_spec_order() {
    let mallory = remote("mallory", "providerb.com");
    let env = env_with_remotes(&[&mallory]).await;
    let alice = local(&env, "alice").await;
    let (guest, _) = guest_of(&env, &alice).await;
    let invite = account_invite(&env).await;

    // A remote signer: 403 before anything else.
    let (s, p) = claim(&env, &mallory, body("ada", &invite)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    // The invite comes first: without one even an invalid handle is 403.
    let (s, p) = claim(&env, &guest, json!({"handle": "guest_x", "password": "x"})).await;
    assert_eq!(
        (s, &p["errorCode"]),
        (StatusCode::FORBIDDEN, &json!("invite_required")),
        "{p}"
    );
    let (s, p) = claim(&env, &guest, body("ada", "not-a-token")).await;
    assert_eq!(
        (s, &p["errorCode"]),
        (StatusCode::FORBIDDEN, &json!("invite_required")),
        "{p}"
    );
    // Then 400: a reserved or invalid handle, the guest's own handle, a
    // short password, a display name with a control character.
    for bad in [
        body("guest_ada", &invite),
        body(handle(&guest), &invite),
        body("A", &invite),
        json!({"handle": "ada", "password": "short", "inviteToken": invite}),
        json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite, "displayName": "A\u{7}"}),
    ] {
        let (s, p) = claim(&env, &guest, bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} {p}");
    }
    // A non-guest with an invalid handle is still 400: the handle is
    // checked before the caller's kind.
    let (s, p) = claim(&env, &alice, body("A", &invite)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{p}");
    // Then 409: the caller is not a guest, or the handle is taken.
    let (s, p) = claim(&env, &alice, body("ada", &invite)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");
    let (s, p) = claim(&env, &guest, body("alice", &invite)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");
    // None of that spent the invite or touched the guest.
    let (s, p) = claim(&env, &guest, body("ada", &invite)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
}

/// A guest of a group of `owner`'s, and that group's id.
async fn guest_of(env: &Env, owner: &Party) -> (Party, String) {
    use common::groups::{create_group, id};
    use common::invites::{create_invite, token};
    let g = id(&create_group(env, owner, json!({"name": "G", "tier": "public"})).await);
    let invite = create_invite(env, owner, &g, json!({"grantsGuest": true})).await;
    let (guest, _) = common::guests::provision(env, &token(&invite)).await;
    (guest, g)
}

#[tokio::test]
async fn a_closed_provider_refuses_every_claim() {
    let env = env_with(EnvOptions {
        registration: Some("closed"),
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let (guest, _) = guest_of(&env, &alice).await;
    let (s, p) = claim(&env, &guest, json!({"handle": "ada", "password": PASSWORD})).await;
    assert_eq!(
        (s, &p["errorCode"]),
        (StatusCode::FORBIDDEN, &json!("registration_closed")),
        "{p}"
    );
}

#[tokio::test]
async fn an_open_provider_takes_a_claim_without_an_invite() {
    // §4.8.1: the claim follows the registration mode (§4.1.1), and open
    // registration needs no invite.
    let env = env_with(EnvOptions {
        registration: Some("open"),
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let (guest, _) = guest_of(&env, &alice).await;
    let (s, p) = claim(&env, &guest, json!({"handle": "ada", "password": PASSWORD})).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["actor"], json!("ada@providera.com"), "{p}");
    assert_ne!(p["profile"]["guest"], json!(true), "{p}");
    assert_eq!(
        login(&env, "ada", PASSWORD, "10.9.0.1").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_expired_guest_not_yet_revoked_may_still_claim() {
    // §4.8.1, lost-conn/ofscp#69: expiry alone is no refusal; only
    // revocation stops an upgrade. The account made carries neither
    // `guest` nor `expiresAt`.
    let (env, _alice, _chan, guest) = setup().await;
    let later = "2026-02-01T12:00:00Z";
    let at =
        time::OffsetDateTime::parse(later, &time::format_description::well_known::Rfc3339).unwrap();
    env.clock.set(at);
    // An invite still valid a month on.
    let invite = env
        .state
        .accounts
        .create_invite(None, None, "admin", at.unix_timestamp())
        .await
        .unwrap()
        .token;
    let expires = env
        .state
        .accounts
        .store
        .find_user(handle(&guest))
        .await
        .unwrap()
        .and_then(|u| u.guest)
        .and_then(|g| g.expires_at)
        .unwrap();
    assert!(expires <= at.unix_timestamp(), "the guest has expired");
    let (s, p) = call_at(
        &env,
        &guest,
        "POST",
        "/api/me/claim",
        Some(body("ada", &invite)),
        later,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["actor"], json!("ada@providera.com"), "{p}");
    assert!(
        p["profile"].get("guest").is_none_or(|g| g == &json!(false)),
        "{p}"
    );
    assert!(p["profile"].get("expiresAt").is_none(), "{p}");
    let ada = env.state.accounts.store.find_user("ada").await.unwrap();
    assert!(ada.is_some_and(|u| u.guest.is_none() && u.is_active()));
}

#[tokio::test]
async fn a_claim_that_stopped_part_way_is_finished_by_the_sweeper() {
    let (env, alice, chan, guest) = setup().await;
    let g1 = say(&env, &guest, &chan, "before the crash", None).await;
    let accounts = &env.state.accounts;
    let now = env.state.verifier.now();
    let hash = accounts.passwords.hash(PASSWORD).await.unwrap();

    // What a claim leaves when its process dies after reserving the handle
    // and freezing the guest, just as re-keying began.
    accounts
        .store
        .reserve_claim("ada", "ada", &hash, handle(&guest), now)
        .await
        .unwrap();
    accounts.store.freeze_guest(handle(&guest)).await.unwrap();
    let rec = Record {
        guest: handle(&guest).to_owned(),
        kind: Kind::Claim,
        target: "ada".to_owned(),
        stage: Stage::Rekeying,
        password_hash: hash,
        display_name: None,
        invite_hash: None,
    };
    record::create(&env.state.db, &rec, now).await.unwrap();
    // Frozen: the guest no longer signs, and the handle is held.
    assert_eq!(
        call(&env, Some(&guest), "GET", "/api/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let invite = account_invite(&env).await;
    let (s, p) = claim(&env, &alice, body("ada", &invite)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");

    // Not stale yet: left alone. Stale: finished.
    assert_eq!(Upgrades::resume_stale(&env.state, now).await.unwrap(), 0);
    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle(&guest)).await, Some(Stage::Settling));
    let ada = signing_as(&guest, "ada@providera.com");
    let (s, me) = call(&env, Some(&ada), "GET", "/api/me", None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["profile"]["displayName"], json!("Guest Ada"), "{me}");
    let messages = timeline(&env, &chan).await;
    assert!(
        messages
            .iter()
            .any(|(id, author, _)| id == &g1 && author == "ada@providera.com"),
        "{messages:?}"
    );
}

#[tokio::test]
async fn a_claim_refused_for_a_taken_handle_leaves_the_guest_as_it_was() {
    let (env, _alice, _chan, guest) = setup().await;
    let invite = account_invite(&env).await;
    // A live registration holds the handle (it is not an account yet, so
    // the early check passes it): the reservation is refused, and undone.
    let other = account_invite(&env).await;
    let held = env
        .state
        .accounts
        .store
        .create_pending(
            "ada",
            "ada",
            "x",
            &re_ofscp_server::accounts::invites::token_hash(&other).unwrap(),
            None,
            env.state.verifier.now(),
        )
        .await;
    assert!(held.is_ok());
    let (s, p) = claim(&env, &guest, body("ada", &invite)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{p}");
    assert!(
        record::get(&env.state.db, handle(&guest))
            .await
            .unwrap()
            .is_none()
    );
    let (s, me) = call(&env, Some(&guest), "GET", "/api/me", None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    // The invite was not spent: another handle claims with it.
    let (s, p) = claim(&env, &guest, body("ada2", &invite)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
}
