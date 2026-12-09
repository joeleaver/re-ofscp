//! What the DM gate relies on when a conversation's entry did not record
//! (spec §6.9; docs/decisions/0030, 0036): the request limit counts the
//! messages delivered, not the entry's record of them, and becoming
//! contacts is consent even when the contact hook's write was lost.

mod common;

use axum::http::StatusCode;
use common::contacts::{accept, ask};
use common::dms::{dm, listed, problem, send, sent, settings};
use common::groups::{Env, Party, env_with_remotes, local, remote};
use ofscp_core::{DmId, LocalId};
use re_ofscp_server::dms::store::{Consent, Entry};

const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

/// `owner`'s entry for their conversation with `peer`.
async fn entry(env: &Env, owner: &Party, peer: &Party) -> Option<Entry> {
    let dm_id = DmId::parse(&dm(owner, peer)).unwrap();
    env.state
        .dms
        .store()
        .entry(&owner.id(), &dm_id)
        .await
        .unwrap()
}

/// Delete `owner`'s entry for their conversation with `peer`, as if
/// recording a delivery had failed.
async fn forget(env: &Env, owner: &Party, peer: &Party) {
    let e = entry(env, owner, peer).await.unwrap();
    env.state.dms.store().delete_entry(&e).await.unwrap();
}

/// Rewrite `owner`'s entry with `peer` to `consent`, set at `at`, as if
/// the write making it `accepted` had been lost.
async fn rewrite(env: &Env, owner: &Party, peer: &Party, consent: Consent, at: i64) {
    let mut e = entry(env, owner, peer).await.unwrap();
    e.consent = consent;
    e.consent_at = at;
    env.state.dms.store().write(&e).await.unwrap();
}

#[tokio::test]
async fn the_request_limit_holds_when_deliveries_were_not_recorded() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    for n in 0..3 {
        sent(&env, &carol, &alice, &format!("f{n}"), "hi?").await;
        forget(&env, &alice, &carol).await;
    }
    problem(
        &send(&env, &carol, &alice, "f3", "hi??").await,
        FORBIDDEN,
        "dm_request_pending",
    );
    // A retry of a delivered one records it again, as a request.
    assert_eq!(
        send(&env, &carol, &alice, "f2", "hi?").await.0,
        StatusCode::OK
    );
    let c = listed(&env, &alice, &dm(&carol, &alice)).await.unwrap();
    assert_eq!(c["consent"], "request");
}

#[tokio::test]
async fn a_retry_records_a_delivery_an_older_message_left_unrecorded() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    let first = sent(&env, &carol, &alice, "o1", "one").await;
    // The second delivery's record is lost: the entry names the first.
    let kept = entry(&env, &alice, &carol).await.unwrap();
    let second = sent(&env, &carol, &alice, "o2", "two").await;
    let mut e = entry(&env, &alice, &carol).await.unwrap();
    e.received = kept.received.clone();
    e.received_seq = kept.received_seq;
    env.state.dms.store().write(&e).await.unwrap();
    assert_eq!(
        listed(&env, &alice, &dm(&carol, &alice)).await.unwrap()["lastMessage"]["id"],
        first["id"]
    );
    // Its retry records it; a retry of the first changes nothing back.
    assert_eq!(
        send(&env, &carol, &alice, "o2", "two").await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&env, &carol, &alice, "o1", "one").await.0,
        StatusCode::OK
    );
    assert_eq!(
        listed(&env, &alice, &dm(&carol, &alice)).await.unwrap()["lastMessage"]["id"],
        second["id"]
    );
}

#[tokio::test]
async fn a_contact_s_conversation_is_accepted_even_when_the_hook_lost_its_write() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);
    // Under `nobody` only the stored state lets bob through (§6.9).
    settings(&env, &alice, "nobody", "requests").await;
    sent(&env, &bob, &alice, "h1", "hi").await;
    assert_eq!(ask(&env, &bob, &alice.actor).await.0, StatusCode::CREATED);
    assert_eq!(accept(&env, &alice, &bob.actor).await.0, StatusCode::OK);

    // As if the hook had failed: the request stands in the entry. The
    // list and the gate both see the conversation as the contact makes
    // it, and store it so.
    rewrite(&env, &alice, &bob, Consent::Request, 0).await;
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "accepted"
    );
    assert_eq!(
        entry(&env, &alice, &bob).await.unwrap().consent,
        Consent::Accepted
    );
    rewrite(&env, &alice, &bob, Consent::Request, 0).await;
    sent(&env, &bob, &alice, "h2", "hello").await;
    assert_eq!(
        entry(&env, &alice, &bob).await.unwrap().consent,
        Consent::Accepted
    );

    // A decline older than the contact is overridden too…
    rewrite(&env, &alice, &bob, Consent::Declined, 1).await;
    sent(&env, &bob, &alice, "h3", "still friends?").await;
    assert_eq!(
        entry(&env, &alice, &bob).await.unwrap().consent,
        Consent::Accepted
    );
    // …but one made after it stands.
    let later = i64::MAX / 2;
    rewrite(&env, &alice, &bob, Consent::Declined, later).await;
    problem(
        &send(&env, &bob, &alice, "h4", "?").await,
        FORBIDDEN,
        "dm_refused",
    );
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "declined"
    );
    // So does one whose time is unknown (written before it was kept).
    rewrite(&env, &alice, &bob, Consent::Declined, 0).await;
    assert_eq!(
        listed(&env, &alice, &ab).await.unwrap()["consent"],
        "declined"
    );
    problem(
        &send(&env, &bob, &alice, "h4", "?").await,
        FORBIDDEN,
        "dm_refused",
    );
}

#[tokio::test]
async fn a_retry_never_moves_an_entry_back_from_a_message_the_log_lost() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    let alice = local(&env, "alice").await;
    sent(&env, &carol, &alice, "g1", "one").await;
    let second = sent(&env, &carol, &alice, "g2", "two").await;
    let held = entry(&env, &alice, &carol).await.unwrap();
    assert_eq!(held.received.as_ref().unwrap().0.as_str(), second["id"]);
    assert!(held.received_seq > 0);
    let gone = LocalId::new("msg_gone").unwrap();

    // The entry names a later message the log no longer has: with its
    // position kept, and as an entry written before positions were
    // (`received_seq` 0), where a message the log lost counts as later.
    for seq in [held.received_seq + 1, 0] {
        let mut e = entry(&env, &alice, &carol).await.unwrap();
        e.received = Some((gone.clone(), held.received.as_ref().unwrap().1));
        e.received_seq = seq;
        env.state.dms.store().write(&e).await.unwrap();
        for (cid, text) in [("g1", "one"), ("g2", "two")] {
            assert_eq!(
                send(&env, &carol, &alice, cid, text).await.0,
                StatusCode::OK
            );
        }
        let after = entry(&env, &alice, &carol).await.unwrap();
        assert_eq!(after.received.unwrap().0, gone);
        assert_eq!(after.received_seq, seq);
    }

    // The kept position is what decides: a lost message kept at a
    // position before the retried one is earlier, so the retry records
    // its delivery (were the log asked instead, the lost message would
    // count as later and the entry stay where it is).
    let mut e = entry(&env, &alice, &carol).await.unwrap();
    e.received = Some((gone.clone(), held.received.as_ref().unwrap().1));
    e.received_seq = held.received_seq - 1;
    env.state.dms.store().write(&e).await.unwrap();
    assert_eq!(
        send(&env, &carol, &alice, "g2", "two").await.0,
        StatusCode::OK
    );
    let after = entry(&env, &alice, &carol).await.unwrap();
    assert_eq!(after.received.unwrap().0.as_str(), second["id"]);
    assert_eq!(after.received_seq, held.received_seq);
}
