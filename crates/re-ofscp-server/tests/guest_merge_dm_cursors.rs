//! Cursors across a guest merge or claim (§7.4 *Cursors across a merge*,
//! lost-conn/ofscp#78; docs/decisions/0036, *Guests*): a conversation's
//! log rebuilt by the upgrade takes a new generation, so a `since` cursor
//! issued before it, the target's or the guest's old `dmId`'s, is
//! truncated rather than replayed from a point it no longer marks, and
//! history refuses it. A log the upgrade never touched resumes as
//! before. A reply listing pages in the same cursors.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::dms::{body, dm, post, read, sent};
use common::groups::{Env, Party};
use common::harness::SIGNED_AT;
use common::upgrade::{PASSWORD, account, account_invite, claim, merge, setup, signing_as};
use common::ws::{Client, serve};
use serde_json::{Value, json};

const QUIET: Duration = Duration::from_millis(300);

/// At `secs` seconds past the signing time.
fn at(env: &Env, secs: i64) {
    env.clock.set(SIGNED_AT + time::Duration::seconds(secs));
}

async fn connect(env: &Env, who: &Party) -> Client {
    let addr = serve(env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.2").await;
    c.authenticate(
        &who.actor,
        &who.key_id,
        &who.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    c
}

/// What resuming `dm_id` after `since`, as `by`, answers: whether the
/// `subscribed` ack lists it as truncated, and the `cursor`s of the
/// events replayed.
async fn resume(env: &Env, by: &Party, dm_id: &str, since: &str) -> (bool, Vec<String>) {
    let mut c = connect(env, by).await;
    let data = json!({"channels": [dm_id], "since": { dm_id: since }});
    c.command("subscribe", data).await;
    let got = c.events_for(QUIET).await;
    assert_eq!(got[0]["type"], "subscribed", "{got:?}");
    let truncated = match got[0]["data"].get("truncated") {
        None => false,
        Some(t) => {
            assert_eq!(*t, json!([dm_id]), "{got:?}");
            true
        }
    };
    let cursors = got[1..]
        .iter()
        .map(|e| e["data"]["cursor"].as_str().unwrap().to_owned())
        .collect();
    (truncated, cursors)
}

/// The cursor of the newest message of `dm_id` as `by` reads it.
async fn newest(env: &Env, by: &Party, dm_id: &str) -> String {
    let (s, page) = read(env, Some(by), dm_id, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    page["page"]["prevCursor"].as_str().unwrap().to_owned()
}

fn id(m: &Value) -> String {
    m["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn an_overlapping_merge_truncates_cursors_issued_before_it() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let carol = account(&env, "carol").await;
    let old = dm(&guest, &bob);
    let new = dm(&carol, &bob);
    at(&env, 1);
    sent(&env, &carol, &bob, "c1", "c1").await;
    at(&env, 2);
    sent(&env, &guest, &bob, "g1", "g1").await;
    at(&env, 3);
    sent(&env, &bob, &carol, "b1", "b1").await;
    // The target's log was never rebuilt: its cursors resume.
    let target = newest(&env, &bob, &new).await;
    assert_eq!(target, "t2");
    assert_eq!(
        resume(&env, &bob, &new, "t1").await,
        (false, vec!["t2".into()])
    );
    let guests = newest(&env, &bob, &old).await;
    assert_eq!(guests, "t1");

    at(&env, 10);
    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // The merged log was rebuilt (c1 g1 b1): t1 and t2 no longer mark
    // the same points, and the guest's cursor is another conversation's.
    for since in [&target, "t1", &guests] {
        assert_eq!(
            resume(&env, &bob, &new, since).await,
            (true, vec![]),
            "{since}"
        );
        let (s, page) = read(&env, Some(&bob), &new, &format!("?cursor={since}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{since}: {page}");
    }
    // A cursor issued since resumes, and is stamped with the new
    // generation, as later events' cursors are.
    let fresh = newest(&env, &bob, &new).await;
    assert_eq!(fresh, "t3g1");
    assert_eq!(resume(&env, &bob, &new, &fresh).await, (false, vec![]));
    at(&env, 11);
    let c2 = sent(&env, &carol, &bob, "c2", "after").await;
    assert_eq!(
        resume(&env, &bob, &new, &fresh).await,
        (false, vec!["t4g1".into()])
    );
    // History pages from it both ways: g1 and c1 before it, c2 after.
    let (s, page) = read(&env, Some(&bob), &new, &format!("?cursor={fresh}")).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(common::dms::ids(&page).len(), 2);
    let (s, page) = read(
        &env,
        Some(&bob),
        &new,
        &format!("?direction=forward&cursor={fresh}"),
    )
    .await;
    assert_eq!(
        (s, common::dms::ids(&page)),
        (StatusCode::OK, vec![id(&c2)])
    );
}

#[tokio::test]
async fn a_claim_truncates_the_guests_old_cursors() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let old = dm(&guest, &bob);
    at(&env, 1);
    let g1 = id(&sent(&env, &guest, &bob, "g1", "g1").await);
    at(&env, 2);
    // b1 replies to g1.
    let mut b = body("b1", Some(&guest), "b1");
    b["reference"] = json!({"type": "reply", "id": g1});
    let (s, b1) = post(&env, Some(&bob), &old, b).await;
    assert_eq!(s, StatusCode::CREATED, "{b1}");
    let before = newest(&env, &bob, &old).await;
    assert_eq!(before, "t2");

    at(&env, 10);
    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, r) = claim(&env, &guest, body).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let ada = signing_as(&guest, r["actor"].as_str().unwrap());
    let new = dm(&ada, &bob);

    // No log was merged, but the `dmId` was re-derived: the old one's
    // cursor, sent for the new one, is another conversation's.
    assert_eq!(resume(&env, &bob, &new, &before).await, (true, vec![]));
    assert_eq!(resume(&env, &bob, &new, "t1").await, (true, vec![]));
    let fresh = newest(&env, &bob, &new).await;
    assert_eq!(fresh, "t2g1");
    assert_eq!(resume(&env, &bob, &new, &fresh).await, (false, vec![]));

    // The reply listing shares the timeline's cursors, generation and
    // all (§7.2): it issues them, takes the history's, and refuses the
    // old generation's.
    let replies = |q: String| {
        let (env, bob, new) = (&env, &bob, &new);
        let path = format!("/{g1}/replies{q}");
        async move { read(env, Some(bob), new, &path).await }
    };
    let (s, page) = replies(String::new()).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(common::dms::ids(&page), [id(&b1)]);
    assert_eq!(page["page"]["prevCursor"], json!(fresh));
    let (s, page) = replies("?direction=forward&cursor=t1g1".into()).await;
    assert_eq!(
        (s, common::dms::ids(&page)),
        (StatusCode::OK, vec![id(&b1)])
    );
    let (s, page) = replies(format!("?cursor={fresh}")).await;
    assert_eq!((s, page["items"].clone()), (StatusCode::OK, json!([])));
    let (s, page) = replies(format!("?cursor={before}")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{page}");
}

#[tokio::test]
async fn a_conversation_the_upgrade_did_not_touch_resumes_as_before() {
    let (env, alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let _carol = account(&env, "carol").await;
    let ab = dm(&alice, &bob);
    at(&env, 1);
    sent(&env, &alice, &bob, "a1", "a1").await;
    sent(&env, &guest, &bob, "g1", "g1").await;
    sent(&env, &bob, &alice, "b1", "b1").await;
    let (s, p) = merge(&env, &guest, "carol", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // Cursors issued before the change, unstamped, still resume a log
    // that was never rebuilt, and its cursors stay unstamped.
    assert_eq!(
        resume(&env, &bob, &ab, "t1").await,
        (false, vec!["t2".into()])
    );
    assert_eq!(newest(&env, &bob, &ab).await, "t2");
    let (s, page) = read(&env, Some(&bob), &ab, "?cursor=t2").await;
    assert_eq!((s, common::dms::ids(&page).len()), (StatusCode::OK, 1));
}
