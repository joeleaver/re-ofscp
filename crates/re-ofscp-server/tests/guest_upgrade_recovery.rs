//! A guest upgrade that does not run straight through (§4.8.1;
//! docs/decisions/0032): resumed by the sweeper after a crash, two merges
//! into one target at once, a guest revoked before the freeze, a refusal
//! cut short, a write that lands after re-keying, a membership clash with
//! a row that is no membership, and the feed bound on a resumed run.

mod common;

use axum::http::StatusCode;
use common::groups::{call, env_with_remotes, join, local};
use common::members::roster;
use common::read_markers::scopes;
use common::upgrade::{
    PASSWORD, account, guest_of, handle_of, marker, markers_of, merge, merge_record, say, setup,
    stage, timeline,
};
use re_ofscp_server::accounts::Disabled;
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_server::upgrade::record::{self, Kind, Record, Refusal, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades};
use re_ofscp_types::Actor;
use serde_json::{Value, json};

/// How many rows `q` finds.
async fn count(env: &common::groups::Env, q: Ql) -> usize {
    env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

#[tokio::test]
async fn a_merge_that_stopped_part_way_is_finished_by_the_sweeper() {
    let (env, _alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let g1 = say(&env, &guest, &chan, "before the crash", None).await;
    let now = env.state.verifier.now();
    let g = handle_of(&guest);
    // What a merge leaves when its process dies as re-keying began.
    env.state.accounts.store.freeze_guest(g).await.unwrap();
    let rec = merge_record(g, "bob", Stage::Rekeying);
    record::create(&env.state.db, &rec, now).await.unwrap();
    assert_eq!(
        call(&env, Some(&guest), "GET", "/api/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(Upgrades::resume_stale(&env.state, now).await.unwrap(), 0);
    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    // Finished: its record is gone with the guest.
    assert_eq!(stage(&env, g).await, None);
    let messages = timeline(&env, &chan).await;
    assert!(
        messages.contains(&(g1, "bob@providera.com".to_owned(), None)),
        "{messages:?}"
    );
    assert!(
        env.state
            .accounts
            .store
            .find_user(g)
            .await
            .unwrap()
            .is_none()
    );
    // Nothing is left for a later sweep.
    let afterwards = env.state.verifier.now() + 2 * RESUME_AFTER_SECS;
    assert_eq!(
        Upgrades::resume_stale(&env.state, afterwards)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn two_merges_into_one_target_at_once_both_land() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let (chan, first) = guest_of(&env, &alice).await;
    let invite =
        common::invites::create_invite(&env, &alice, &chan.g, json!({"grantsGuest": true})).await;
    let (second, _) = common::guests::provision(&env, &common::invites::token(&invite)).await;
    let bob = account(&env, "bob").await;
    let m1 = say(&env, &first, &chan, "first", Some("same")).await;
    let m2 = say(&env, &second, &chan, "second", Some("same")).await;

    let (a, b) = tokio::join!(
        merge(&env, &first, "bob", PASSWORD),
        merge(&env, &second, "bob", PASSWORD)
    );
    assert_eq!(a.0, StatusCode::OK, "{}", a.1);
    assert_eq!(b.0, StatusCode::OK, "{}", b.1);
    // Both messages are bob's; one keeps the shared clientMessageId.
    let messages = timeline(&env, &chan).await;
    let bobs: Vec<_> = messages
        .iter()
        .filter(|(id, author, _)| (id == &m1 || id == &m2) && author == &bob.actor)
        .collect();
    assert_eq!(bobs.len(), 2, "{messages:?}");
    assert_eq!(
        bobs.iter().filter(|(_, _, c)| c.is_some()).count(),
        1,
        "{messages:?}"
    );
    // bob holds one membership.
    let members = roster(&env, &alice, &chan.g).await;
    assert_eq!(
        members.iter().filter(|(a, _)| a == &bob.actor).count(),
        1,
        "{members:?}"
    );
}

#[tokio::test]
async fn a_guest_revoked_before_its_freeze_is_not_merged() {
    let (env, _alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let g1 = say(&env, &guest, &chan, "mine", None).await;
    let g = handle_of(&guest);
    let accounts = &env.state.accounts;
    let user = accounts.store.find_user(g).await.unwrap().unwrap();
    let now = env.state.verifier.now();
    // Its merge request verified, then the guest was revoked, then the
    // merge began.
    assert_eq!(
        accounts.disable_account(&user, now).await.unwrap(),
        Disabled::Done
    );
    let rec = merge_record(g, "bob", Stage::Starting);
    record::create(&env.state.db, &rec, now).await.unwrap();
    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, g).await, None);
    let user = accounts.store.find_user(g).await.unwrap().unwrap();
    assert!(!user.is_active(), "the guest stays revoked");
    let messages = timeline(&env, &chan).await;
    assert!(
        messages.contains(&(g1, guest.actor.clone(), None)),
        "{messages:?}"
    );
}

#[tokio::test]
async fn a_guest_being_upgraded_is_not_revoked_under_it() {
    let (env, _alice, _chan, guest) = setup().await;
    let g = handle_of(&guest);
    let accounts = &env.state.accounts;
    let user = accounts.store.find_user(g).await.unwrap().unwrap();
    accounts.store.freeze_guest(g).await.unwrap();
    // An admin's disable, read before the freeze, lands after it.
    assert_eq!(
        accounts.disable_account(&user, 0).await.unwrap(),
        Disabled::Upgrading
    );
    // Nor does the expiry sweeper revoke it, however late.
    assert_eq!(
        accounts.revoke_expired_guests(i64::MAX / 2).await.unwrap(),
        0
    );
    let user = accounts.store.find_user(g).await.unwrap().unwrap();
    assert_eq!(user.status, "upgrading");
}

#[tokio::test]
async fn a_refusal_cut_short_is_only_ever_undone() {
    let (env, _alice, _chan, guest) = setup().await;
    let g = handle_of(&guest);
    let accounts = &env.state.accounts;
    let now = env.state.verifier.now();
    let hash = accounts.passwords.hash(PASSWORD).await.unwrap();
    // A claim refused (the handle was taken), whose process died after
    // recording the refusal and before undoing it. The handle is free
    // again by the time the sweeper comes.
    accounts
        .store
        .reserve_claim("ada", "ada", &hash, g, now)
        .await
        .unwrap();
    accounts.store.freeze_guest(g).await.unwrap();
    let rec = Record {
        guest: g.to_owned(),
        kind: Kind::Claim,
        target: "ada".to_owned(),
        stage: Stage::Refused(Refusal::HandleTaken),
        password_hash: hash,
        display_name: None,
        invite_hash: None,
    };
    record::create(&env.state.db, &rec, now).await.unwrap();
    let later = now + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, g).await, None);
    // The guest is itself again, and no account was made.
    let (s, me) = call(&env, Some(&guest), "GET", "/api/me", None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    let ada = Ql::new("User.filter(.handle == ").str("ada").raw(")");
    assert_eq!(count(&env, ada).await, 0);
}

#[tokio::test]
async fn a_write_that_lands_after_rekeying_is_refused() {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    // The guest's marker, committed before the merge.
    let mine = marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    env.state.db.execute(&mine).await.unwrap();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    // A marker written under the guest's name by a request verified
    // before the freeze, after re-keying: its guard refuses it, and
    // nothing lands under the guest's name.
    let late = marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    assert_eq!(
        env.state.db.execute(&late).await,
        Err(DbError::GuestUpgraded {
            guest: handle_of(&guest).to_owned(),
            target: "bob".to_owned(),
        })
    );
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    assert_eq!(markers_of(&env, &guest.actor).await, 0);
    // bob's marker is the guest's earlier one, moved by the single pass.
    let got = scopes(&env, &bob).await;
    let entry = got.iter().find(|s| s["scopeId"] == chan.c).unwrap();
    assert_eq!(entry["lastReadMessageId"], json!(g1), "{got:?}");
}

#[tokio::test]
async fn a_guests_membership_replaces_the_targets_dead_row() {
    let (env, alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    // bob's membership is being removed: its row is `leaving`, dead.
    let leaving = Ql::new("Membership.filter(.key == ")
        .str(&format!("{} {}", chan.g, bob.actor))
        .raw(").update({ status: \"leaving\" })");
    env.state.db.execute(&leaving).await.unwrap();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    // The guest's active membership was not lost: bob is a member, with
    // the guest's role.
    let members = roster(&env, &alice, &chan.g).await;
    assert!(
        members.contains(&(bob.actor.clone(), "guest".to_owned())),
        "{members:?}"
    );
}

#[tokio::test]
async fn a_resumed_feed_move_still_cuts_the_feed_to_its_bound() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    // bob's feed is past its bound with an entry the window left behind:
    // what a run that moved entries and stopped before pruning leaves.
    let feed = Ql::new("NotificationFeed.create({ owner: ")
        .str(&bob.actor)
        .raw(", last_n: 600 })");
    env.state.db.execute(&feed).await.unwrap();
    let old = Ql::new("Notification.create({ id: \"ntf_old\", source_key: ")
        .str(&format!("{} msg_old", bob.actor))
        .raw(", owner: ")
        .str(&bob.actor)
        .raw(", n: 50, kind: \"message\", message_id: \"msg_old\", channel_id: \"chn_x\", group_id: \"grp_x\", author: \"x@providera.com\", created_at: 0, seen_at: 0, read_at: 0 })");
    env.state.db.execute(&old).await.unwrap();
    // The resumed run finds nothing left of the guest's to move.
    let g = Actor::parse_canonical(&guest.actor).unwrap();
    let b = Actor::parse_canonical(&bob.actor).unwrap();
    env.state.notifications.move_feed(&g, &b).await.unwrap();
    let kept = Ql::new("Notification.filter(.id == \"ntf_old\")");
    assert_eq!(count(&env, kept).await, 0);
}
