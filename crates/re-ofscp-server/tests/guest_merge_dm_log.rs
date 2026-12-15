//! A guest upgrade moves the log of each of the guest's direct
//! conversations to the re-derived `dmId` (§4.8.1, §7.4;
//! docs/decisions/0036, *Guests*): history, single reads, replies,
//! reactions, cursors and unread counts all answer under the new `dmId`,
//! and the old one no longer does. Where the target already talked with
//! the same counterparty, the two logs are merged by time, and each
//! participant keeps the further-forward read marker; the guest's
//! conversation with its own target is dropped.

mod common;

use axum::http::StatusCode;
use common::dms::{body, dm, listed, post, read, send, sent};
use common::groups::{Env, Party};
use common::harness::SIGNED_AT;
use common::read_markers::{mark, scopes, unread};
use common::upgrade::{PASSWORD, account, merge, setup};
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_server::messages::{Draft, Scope, validate};
use re_ofscp_types::wire::{MessageCreate, ReactionPut};
use serde::Deserialize;
use serde_json::{Value, json};

fn id(m: &Value) -> String {
    m["id"].as_str().unwrap().to_owned()
}

/// The ids of `dm`'s history as `by` reads it (newest first), oldest
/// first.
async fn history(env: &Env, by: &Party, dm: &str) -> Vec<String> {
    let (s, page) = read(env, Some(by), dm, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let mut got = common::dms::ids(&page);
    got.reverse();
    got
}

/// At `secs` seconds past the signing time.
fn at(env: &Env, secs: i64) {
    env.clock.set(SIGNED_AT + time::Duration::seconds(secs));
}

#[derive(Deserialize)]
struct Any {
    #[allow(dead_code)]
    channel_id: String,
}

/// The tables keyed by a log.
const LOG_TABLES: [&str; 3] = [
    "Message.filter(.channel_id == ",
    "TimelineEvent.filter(.channel_id == ",
    "Reaction.filter(.channel_id == ",
];

/// How many rows of the log tables are still keyed by `dm`.
async fn rows_under(env: &Env, dm: &str) -> usize {
    let mut n = 0;
    for head in LOG_TABLES {
        let q = Ql::new(head).str(dm).raw(")");
        n += env.state.db.fetch::<Any>(&q).await.unwrap().len();
    }
    n
}

#[tokio::test]
async fn a_guests_conversations_move_to_the_targets_dm_ids() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    let old = dm(&guest, &bob);

    at(&env, 1);
    let b1 = id(&sent(&env, &bob, &guest, "b1", "one").await);
    at(&env, 2);
    let g1 = id(&sent(&env, &guest, &bob, "g1", "two").await);
    at(&env, 3);
    let mut reply = body("b2", Some(&guest), "a reply");
    reply["reference"] = json!({"type": "reply", "id": g1});
    let (s, r1) = post(&env, Some(&bob), &old, reply).await;
    assert_eq!(s, StatusCode::CREATED, "{r1}");
    let b3 = id(&sent(&env, &bob, &guest, "b3", "three").await);
    let scope = Scope::dm(ofscp_core::DmId::parse(&old).unwrap());
    env.state
        .messages
        .in_scope(&scope)
        .add_reaction(&bob.id(), &g1, "up", Ok(&ReactionPut::default()), None)
        .await
        .unwrap();
    // Bob has read everything; the guest the first message only.
    mark(&env, &bob, &[(&old, &g1)]).await;
    mark(&env, &guest, &[(&old, &b1)]).await;

    at(&env, 10);
    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let new = dm(&carol, &bob);
    assert_eq!(
        history(&env, &bob, &new).await,
        [b1.clone(), g1.clone(), id(&r1), b3.clone()]
    );
    assert_eq!(history(&env, &carol, &new).await.len(), 4);
    let (s, m) = read(&env, Some(&bob), &new, &format!("/{g1}")).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["author"], carol.actor.as_str());
    let (s, page) = read(&env, Some(&bob), &new, &format!("/{g1}/replies")).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(common::dms::ids(&page), [id(&r1)]);
    let (_, page) = read(&env, Some(&bob), &new, "?limit=100").await;
    let item = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == g1.as_str())
        .unwrap();
    assert_eq!(item["reactions"][0]["author"], bob.actor.as_str(), "{item}");
    // A cursor walks the moved log one message at a time.
    let mut seen = Vec::new();
    let mut query = "?limit=1".to_owned();
    loop {
        let (s, page) = read(&env, Some(&bob), &new, &query).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        seen.extend(common::dms::ids(&page));
        match page["page"]["nextCursor"].as_str() {
            Some(c) => query = format!("?limit=1&cursor={c}"),
            None => break,
        }
    }
    seen.sort();
    let mut all = vec![b1, g1, id(&r1), b3];
    all.sort();
    assert_eq!(seen, all);
    // The markers moved: bob has read up to the target's message, and
    // the target has two of bob's to read (a reply among them).
    assert_eq!(unread(&env, &bob, &new).await, 0);
    assert_eq!(unread(&env, &carol, &new).await, 2);
    // The old `dmId` answers nothing, and holds nothing.
    let (s, _) = read(&env, Some(&bob), &old, "").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(rows_under(&env, &old).await, 0);
    assert!(listed(&env, &bob, &new).await.is_some());
    assert!(listed(&env, &carol, &new).await.is_some());
}

#[tokio::test]
async fn an_overlapping_conversation_is_merged_by_time() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    let old = dm(&guest, &bob);
    let new = dm(&carol, &bob);

    at(&env, 1);
    let c1 = id(&sent(&env, &carol, &bob, "same", "c1").await);
    at(&env, 2);
    let g1 = id(&sent(&env, &guest, &bob, "same", "g1").await);
    at(&env, 3);
    let b1 = id(&sent(&env, &bob, &carol, "b1", "b1").await);
    at(&env, 4);
    let b2 = id(&sent(&env, &bob, &guest, "b2", "b2").await);
    at(&env, 5);
    let g2 = id(&sent(&env, &guest, &bob, "g2", "g2").await);
    // Bob read further in the guest's conversation, carol further in the
    // guest's than in her own.
    mark(&env, &bob, &[(&new, &c1), (&old, &g1)]).await;
    mark(&env, &carol, &[(&new, &b1)]).await;
    mark(&env, &guest, &[(&old, &b2)]).await;

    at(&env, 10);
    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // One timeline, in time order, under the target's `dmId`.
    let merged = vec![c1.clone(), g1.clone(), b1, b2, g2];
    assert_eq!(history(&env, &bob, &new).await, merged);
    assert_eq!(history(&env, &carol, &new).await, merged);
    // The further-forward marker of each: bob has g2 to read, carol none.
    assert_eq!(unread(&env, &bob, &new).await, 1);
    assert_eq!(unread(&env, &carol, &new).await, 0);
    assert!(
        !scopes(&env, &bob)
            .await
            .iter()
            .any(|s| s["scopeId"] == old.as_str())
    );
    // One conversation each; the moved message's colliding
    // `clientMessageId` was cleared, so a retry answers the target's.
    assert!(listed(&env, &bob, &old).await.is_none());
    let (s, again) = send(&env, &carol, &bob, "same", "c1").await;
    assert_eq!((s, id(&again)), (StatusCode::OK, c1));
    // New messages follow the merged ones.
    let g3 = id(&sent(&env, &carol, &bob, "c2", "after").await);
    assert_eq!(history(&env, &bob, &new).await.last(), Some(&g3));
    assert_eq!(rows_under(&env, &old).await, 0);
}

#[tokio::test]
async fn the_guests_conversation_with_its_target_is_dropped() {
    let (env, _alice, _chan, guest) = setup().await;
    let carol = account(&env, "carol").await;
    let old = dm(&guest, &carol);
    let g1 = id(&sent(&env, &guest, &carol, "g1", "hi me").await);
    sent(&env, &carol, &guest, "c1", "hi you").await;
    mark(&env, &carol, &[(&old, &g1)]).await;

    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let (s, _) = read(&env, Some(&carol), &old, "").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(listed(&env, &carol, &old).await.is_none());
    assert!(
        !scopes(&env, &carol)
            .await
            .iter()
            .any(|s| s["scopeId"] == old.as_str())
    );
    assert_eq!(rows_under(&env, &old).await, 0);
}

#[tokio::test]
async fn a_dm_racing_the_merge_is_moved_or_refused() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    let old = dm(&guest, &bob);
    let first = id(&sent(&env, &bob, &guest, "b0", "before").await);

    let sends = async {
        let mut accepted = Vec::new();
        for i in 0..12 {
            let (s, m) = send(&env, &bob, &guest, &format!("r{i}"), "racing").await;
            if s == StatusCode::CREATED {
                accepted.push(id(&m));
            }
            tokio::task::yield_now().await;
        }
        accepted
    };
    let ((s, p), accepted) = tokio::join!(merge(&env, &guest, "carol", PASSWORD), sends);
    assert_eq!(s, StatusCode::OK, "{p}");

    // Every message that was accepted is in the moved log; none is left
    // behind under the old `dmId`.
    let new = dm(&carol, &bob);
    let got = history(&env, &bob, &new).await;
    assert_eq!(got[0], first);
    for m in &accepted {
        assert!(got.contains(m), "{m} not in {got:?}");
    }
    assert_eq!(got.len(), 1 + accepted.len());
    assert_eq!(rows_under(&env, &old).await, 0);
}

#[tokio::test]
async fn a_late_write_into_the_merged_guests_conversation_is_refused() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    let old = dm(&guest, &bob);
    at(&env, 1);
    let g1 = id(&sent(&env, &guest, &bob, "g1", "one").await);
    at(&env, 2);
    let b1 = id(&sent(&env, &bob, &guest, "b1", "two").await);
    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let new = dm(&carol, &bob);
    assert_eq!(history(&env, &bob, &new).await, [g1.clone(), b1.clone()]);

    // Writes into the old conversation, by requests of bob's that
    // resolved both participants before the merge, land late. A message
    // finds the old log `rekeyed` and is refused (0036, *Fencing*).
    let (g, b) = (guest.id(), bob.id());
    let body = json!({"content": {"mime": "text/plain", "text": "late"}});
    let head = validate::head(&body).unwrap();
    let req: MessageCreate = serde_json::from_value(body).unwrap();
    let doc = validate::new_doc(&head.kind, &req, Vec::new()).unwrap();
    let draft = Draft {
        actor: &b,
        kind: &head.kind,
        client_message_id: None,
        parent: None,
        doc: &doc,
    };
    let scope = Scope::dm(ofscp_core::DmId::parse(&old).unwrap());
    let guarded = [g.to_string(), b.to_string()];
    let written = env
        .state
        .messages
        .in_scope_guarded(&scope, &guarded)
        .create(&draft, None)
        .await;
    assert!(written.is_err(), "{written:?}");
    // A write keyed by the old `dmId` that takes no log position (bob's
    // read marker there), guarded on the guest as the DM layer guards
    // every write into a conversation with one (docs/decisions/0040), is
    // refused by the guest's guard. So nothing is left under the old
    // `dmId` for a later pass to find (the leftover-log search of
    // decision 0036 is retired).
    let marker = Ql::new("ReadMarker.create({ key: ")
        .str(&format!("{} {old}", bob.actor))
        .raw(", owner: ")
        .actor(&bob.actor)
        .raw(", scope_id: ")
        .str(&old)
        .raw(", message_id: ")
        .str(&b1)
        .raw(", n: 2, own: 1, updated_at: 0 })")
        .guarded_on(&guest.actor);
    let refused = env.state.db.execute(&marker).await;
    assert!(
        matches!(&refused, Err(DbError::GuestUpgraded { target, .. }) if target == "carol"),
        "{refused:?}"
    );
    let left = Ql::new("ReadMarker.filter(.scope_id == ")
        .str(&old)
        .raw(")");
    assert!(env.state.db.fetch::<Value>(&left).await.unwrap().is_empty());
    assert_eq!(rows_under(&env, &old).await, 0);
    assert_eq!(history(&env, &bob, &new).await, [g1, b1]);
}

/// §7.4 *Cursors across a merge* (lost-conn/ofscp#79): the merge drops
/// the edit and delete events of both sides, so a target's message
/// deleted, or edited, before the merge still stands as it did, a
/// tombstone or its edited content, and holds one position.
#[tokio::test]
async fn a_targets_deleted_or_edited_message_keeps_its_standing() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    let new = dm(&carol, &bob);
    let scope = Scope::dm(ofscp_core::DmId::parse(&new).unwrap());
    let target = env.state.messages.in_scope(&scope);

    at(&env, 1);
    let c1 = id(&sent(&env, &carol, &bob, "c1", "c1").await);
    at(&env, 2);
    let c2 = id(&sent(&env, &carol, &bob, "c2", "c2").await);
    at(&env, 3);
    let g1 = id(&sent(&env, &guest, &bob, "g1", "g1").await);
    at(&env, 4);
    let edit = json!({"content": {"mime": "text/plain", "text": "c1, edited"}});
    target.edit(&carol.id(), &c1, edit, None).await.unwrap();
    at(&env, 5);
    target.delete(&carol.id(), &c2, false, None).await.unwrap();
    at(&env, 6);
    let b1 = id(&sent(&env, &bob, &carol, "b1", "b1").await);

    at(&env, 10);
    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // Each message holds one position, in time order, and the edit and
    // the delete hold none.
    let merged = [c1.clone(), c2.clone(), g1, b1];
    for (want, m) in merged.iter().enumerate() {
        let got = target.message(m).await.unwrap();
        let want = i64::try_from(want).unwrap() + 1;
        assert_eq!((got.seq, got.n), (want, Some(want)), "{m}");
    }
    let q = Ql::new("TimelineEvent.filter(.channel_id == ")
        .str(&new)
        .raw(")");
    assert!(env.state.db.fetch::<Any>(&q).await.unwrap().is_empty());
    // The deleted one is still a tombstone, the edited one still edited.
    assert!(target.message(&c2).await.unwrap().is_deleted());
    let (s, m) = read(&env, Some(&bob), &new, &format!("/{c1}")).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["content"]["text"], "c1, edited", "{m}");
    let (s, m) = read(&env, Some(&bob), &new, &format!("/{c2}")).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["deletedAt"], "2026-01-01T12:00:05Z", "{m}");
    assert_eq!(m["content"]["text"], "", "{m}");
}
