//! Two local guests with rows in common, upgraded (docs/decisions/0040):
//! a contact pair, and a direct conversation with messages and read
//! markers both ways. Every re-keying write that names the other guest is
//! a point write its guard accepts, so the upgrade finishes and every row
//! is re-keyed; and when both upgrade at once, their re-keying passes take
//! turns at the provider's lease, so neither leaves a row or a log under
//! either old name.

mod common;

use axum::http::StatusCode;
use common::dms::{dm, dm_of, sent};
use common::gated::Gated;
use common::groups::{Env, Party};
use common::harness::SIGNED_AT;
use common::read_markers::mark;
use common::upgrade::{
    PASSWORD, account, account_invite, claim, guest_of, handle_of, merge, setup, stage,
};
use re_ofscp_server::contacts::store::{Created, PairStore, state};
use re_ofscp_server::db::Ql;
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades, tombstone};
use re_ofscp_types::Actor;
use serde::Deserialize;
use serde_json::{Value, json};

fn now() -> i64 {
    SIGNED_AT.unix_timestamp()
}

fn id(p: &Party) -> Actor {
    Actor::parse_canonical(&p.actor).unwrap()
}

fn mid(m: &Value) -> String {
    m["id"].as_str().unwrap().to_owned()
}

#[derive(Deserialize)]
struct Any {}

/// How many rows of the tables a conversation's `dmId` keys are still
/// keyed by `dm`, its log included.
async fn rows_under(env: &Env, dm: &str) -> usize {
    let heads = [
        "Message.filter(.channel_id == ",
        "TimelineEvent.filter(.channel_id == ",
        "Reaction.filter(.channel_id == ",
        "MessageTally.filter(.channel_id == ",
        "ReadMarker.filter(.scope_id == ",
        "UploadUse.filter(.scope == ",
        "DmPair.filter(.dm_id == ",
        "DmEntry.filter(.dm_id == ",
    ];
    let mut n = 0;
    for head in heads {
        let q = Ql::new(head).str(dm).raw(")");
        n += env.state.db.fetch::<Any>(&q).await.unwrap().len();
    }
    n
}

/// Whether `dm`'s log is stored, as anything but `rekeyed` (the state a
/// moved log keeps for good, with no row under it).
async fn live_log(env: &Env, dm: &str) -> bool {
    #[derive(Deserialize)]
    struct Log {
        state: String,
    }
    let q = Ql::new("ChannelLog.filter(.channel_id == ")
        .str(dm)
        .raw(")");
    let rows = env.state.db.fetch::<Log>(&q).await.unwrap();
    rows.iter().any(|r| r.data.state != "rekeyed")
}

/// How many rows anywhere in the tables the re-keying registry covers name
/// `who` (a canonical actor) in their actor fields, by the fields' own
/// lookups: the ones this file's tests can leave.
async fn rows_naming(env: &Env, who: &str) -> usize {
    let heads = [
        "ContactPair.filter(.a == ",
        "ContactPair.filter(.b == ",
        "ContactPair.filter(.requester == ",
        "Message.filter(.author == ",
        "ReadMarker.filter(.owner == ",
        "DmPair.filter(.a == ",
        "DmPair.filter(.b == ",
        "DmEntry.filter(.owner == ",
        "DmEntry.filter(.peer == ",
    ];
    let mut n = 0;
    for head in heads {
        let q = Ql::new(head).str(who).raw(")");
        n += env.state.db.fetch::<Any>(&q).await.unwrap().len();
    }
    n
}

/// Resume stale upgrades until neither guest has a record left.
async fn settle_both(env: &Env, one: &Party, two: &Party) {
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    for _ in 0..4 {
        if stage(env, handle_of(one)).await.is_none() && stage(env, handle_of(two)).await.is_none()
        {
            return;
        }
        Upgrades::resume_stale(&env.state, later).await.unwrap();
    }
    assert_eq!(stage(env, handle_of(one)).await, None);
    assert_eq!(stage(env, handle_of(two)).await, None);
}

/// Claim `guest` as `handle`; the claim's answer.
async fn claim_as(env: &Env, guest: &Party, handle: &str) -> (StatusCode, Value) {
    let invite = account_invite(env).await;
    let body = json!({"handle": handle, "password": PASSWORD, "inviteToken": invite});
    claim(env, guest, body).await
}

#[tokio::test]
async fn two_guests_who_are_contacts_are_both_re_keyed() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let bob = account(&env, "bob").await;
    let store = PairStore::new(env.state.db.clone());
    let Created::Written(row) = store.create(&id(&one), &id(&two), now()).await.unwrap() else {
        panic!("a pair already");
    };
    store.accept(&row, now()).await.unwrap().unwrap();

    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let pair = store.get(&id(&bob), &id(&two)).await.unwrap().unwrap();
    assert_eq!(pair.state, state::ACCEPTED);
    assert_eq!(pair.requester, bob.actor);

    let (s, p) = claim_as(&env, &two, "dora").await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let dora = id(&common::upgrade::signing_as(&two, "dora@providera.com"));
    let pair = store.get(&id(&bob), &dora).await.unwrap().unwrap();
    assert_eq!(pair.state, state::ACCEPTED);
    for guest in [&one, &two] {
        assert_eq!(rows_naming(&env, &guest.actor).await, 0, "{}", guest.actor);
    }
}

/// Two guests' conversation: a message each way, then each has read the
/// other's. The ids of the guest `one`'s and of `two`'s.
async fn conversation(env: &Env, one: &Party, two: &Party) -> (String, String) {
    let m1 = mid(&sent(env, one, two, "c1", "from one").await);
    let m2 = mid(&sent(env, two, one, "c2", "from two").await);
    let old = dm(one, two);
    mark(env, two, &[(&old, &m1)]).await;
    mark(env, one, &[(&old, &m2)]).await;
    (m1, m2)
}

/// The message ids of `dm`'s log, sorted.
async fn messages_in(env: &Env, dm: &str) -> Vec<String> {
    #[derive(Deserialize)]
    struct Row {
        message_id: String,
    }
    let q = Ql::new("Message.filter(.channel_id == ").str(dm).raw(")");
    let mut ids: Vec<String> = env
        .state
        .db
        .fetch::<Row>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.data.message_id)
        .collect();
    ids.sort();
    ids
}

/// The read markers of `dm`, as `(owner, message)`, sorted.
async fn markers_in(env: &Env, dm: &str) -> Vec<(String, String)> {
    #[derive(Deserialize)]
    struct Row {
        owner: String,
        message_id: String,
    }
    let q = Ql::new("ReadMarker.filter(.scope_id == ").str(dm).raw(")");
    let mut got: Vec<(String, String)> = env
        .state
        .db
        .fetch::<Row>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.data.owner, r.data.message_id))
        .collect();
    got.sort();
    got
}

#[tokio::test]
async fn two_guests_who_talked_one_merged() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let bob = account(&env, "bob").await;
    let (m1, m2) = conversation(&env, &one, &two).await;
    let old = dm(&one, &two);

    let (s, p) = merge(&env, &one, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let new = dm(&bob, &two);
    let mut want = vec![m1.clone(), m2.clone()];
    want.sort();
    assert_eq!(messages_in(&env, &new).await, want);
    let mut marks = vec![(bob.actor.clone(), m2), (two.actor.clone(), m1)];
    marks.sort();
    assert_eq!(markers_in(&env, &new).await, marks);
    assert_eq!(rows_under(&env, &old).await, 0);
    assert!(!live_log(&env, &old).await);
    assert_eq!(rows_naming(&env, &one.actor).await, 0);
}

/// Both guests of [`conversation`] upgrading at once: `one` merged into
/// bob, `two` claimed as dora. Checks that neither old name, nor any
/// conversation either one was part of, keeps a row.
async fn both_finish(env: &Env, one: &Party, two: &Party, ids: (String, String)) {
    let bob = id(&common::upgrade::signing_as(one, "bob@providera.com"));
    let dora = id(&common::upgrade::signing_as(two, "dora@providera.com"));
    settle_both(env, one, two).await;
    for (guest, target) in [(one, "bob"), (two, "dora")] {
        let t = tombstone::find(&env.state.db, handle_of(guest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(t.target, target);
        assert_eq!(rows_naming(env, &guest.actor).await, 0, "{}", guest.actor);
    }
    let old = dm(one, two);
    let halfway = [
        dm_of(&bob.to_string(), &two.actor),
        dm_of(&one.actor, &dora.to_string()),
    ];
    for dm in std::iter::once(&old).chain(&halfway) {
        assert_eq!(rows_under(env, dm).await, 0, "{dm}");
        assert!(!live_log(env, dm).await, "{dm}");
    }
    let new = ofscp_core::dm_id(&bob, &dora).to_string();
    let mut want = vec![ids.0.clone(), ids.1.clone()];
    want.sort();
    assert_eq!(messages_in(env, &new).await, want);
    let mut marks = vec![(bob.to_string(), ids.1), (dora.to_string(), ids.0)];
    marks.sort();
    assert_eq!(markers_in(env, &new).await, marks);
}

#[tokio::test]
async fn two_guests_who_talked_upgrading_at_once_both_finish() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let _bob = account(&env, "bob").await;
    let ids = conversation(&env, &one, &two).await;
    let (a, b) = tokio::join!(
        merge(&env, &one, "bob", PASSWORD),
        claim_as(&env, &two, "dora"),
    );
    // One may have found the other holding the lease (`503`); the
    // sweeper then finishes it.
    for (s, p) in [&a, &b] {
        assert!(
            *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE,
            "{s} {p}"
        );
    }
    both_finish(&env, &one, &two, ids).await;
}

/// The race of a guest re-keyed while the other's move of their
/// conversation is between two of its writes: `one`'s upgrade, through a
/// second process, is held at the first write of that move, after its
/// pass rewrote their pair to the target's name; meanwhile `two` is
/// claimed, through the first. `two`'s re-keying must wait for `one`'s
/// pass, which holds the lease.
async fn held_mid_move(needle: fn(&str) -> String) {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let bob = account(&env, "bob").await;
    let ids = conversation(&env, &one, &two).await;
    let text: &'static str = Box::leak(needle(&dm(&bob, &two)).into_boxed_str());
    let mut gated = Gated::new(&env, text).await;
    // The move writes several messages at once: hold only the first.
    gated.hold_once(text);
    let (_state, app) = gated.provider(&env).await;
    let req = common::groups::request(
        Some(&one),
        "POST",
        "/api/me/merge",
        Some(&json!({"handle": "bob", "password": PASSWORD})),
    );
    let merging = tokio::spawn(async move { common::harness::send(&app, req).await });
    let held = gated.held().await;
    // The other guest's upgrade cannot begin re-keying meanwhile.
    let (s, p) = claim_as(&env, &two, "dora").await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{p}");
    assert_eq!(
        common::upgrade::lease_holder(&env).await.as_deref(),
        Some(handle_of(&one))
    );
    drop(held);
    let (s, body, _, _) = merging.await.unwrap();
    assert_eq!(s, StatusCode::OK, "{body}");
    both_finish(&env, &one, &two, ids).await;
}

#[tokio::test]
async fn a_guest_is_not_re_keyed_between_the_pair_write_and_the_move() {
    // The move's first read of the target's conversation, right after
    // the pair naming it was written.
    held_mid_move(|new| format!("ChannelLog.filter(.channel_id == \"{new}\")")).await;
}

#[tokio::test]
async fn a_guest_is_not_re_keyed_in_the_middle_of_the_others_move() {
    // A message held at its placeholder in the target's conversation:
    // both logs are part way through the move.
    held_mid_move(|new| format!("pos: \"{new}:~g")).await;
}
