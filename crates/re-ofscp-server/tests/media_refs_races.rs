//! The sweeper racing the writers that claim and release uploads (§5.8
//! *Revocation*; docs/decisions/0029), driven step by step: each guard
//! the sweeper's writes carry is shown to stop a write that would lose a
//! reference. And a pass that the object store fails partway.

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::accounts::{Env, EnvOptions, env_with};
use common::groups::{Party, local};
use common::harness::SIGNED_AT;
use common::media::media_env;
use common::media_refs::{
    HOUR, at, carrying, holders, id, media, png, removed, row, served, sweep_at,
};
use common::messages::{Chan, call, post, public_channel};
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::holders::{Held, holds};
use re_ofscp_server::media::rows::LIVE;
use re_ofscp_server::media::store::{
    MemoryStore, ObjectBody, ObjectStore, StoreError, StoreFuture,
};
use serde_json::{Value, json};

/// `PATCH` message `m` to carry `attachments`.
async fn reattach(env: &Env, by: &Party, chan: &Chan, m: &Value, attachments: &[&Value]) {
    let (s, edited) = call(
        env,
        Some(by),
        "PATCH",
        &chan.message(id(m)),
        Some(carrying(attachments)),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{edited}");
}

/// `DELETE` message `m`.
async fn delete(env: &Env, by: &Party, chan: &Chan, m: &Value) {
    let (s, _) = call(env, Some(by), "DELETE", &chan.message(id(m)), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

/// Whether each of `att`'s use rows' holders still holds it, as the
/// sweeper asks.
async fn held_by(env: &Env, att: &Value) -> Vec<bool> {
    let url = att["url"].as_str().unwrap();
    let held = Held {
        upload_id: id(att),
        url,
    };
    let mut out = Vec::new();
    for u in media(env).rows().uses_of(id(att)).await.unwrap() {
        out.push(holds(&env.state.db, &u.holder, held).await.unwrap());
    }
    out
}

#[tokio::test]
async fn a_use_refreshed_after_the_sweeper_read_it_is_not_dropped() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "a.png").await;
    let m = post(&env, &alice, &chan, carrying(&[&att])).await;
    let holder = format!("m {}", id(&m));

    // An edit drops the attachment, which sends the upload to be swept.
    at(&env, 60);
    reattach(&env, &alice, &chan, &m, &[]).await;

    // Once the use is stale, the sweeper reads the upload and its use,
    // and finds the message no longer carries it…
    at(&env, 11 * 60);
    let read = row(&env, id(&att)).await.unwrap();
    let uses = media(&env).rows().uses_of(id(&att)).await.unwrap();
    assert_eq!(uses.len(), 1);
    assert_eq!(held_by(&env, &att).await, [false]);

    // …then alice attaches it again, refreshing the use and bumping
    // `claims`, before the sweeper's drop lands.
    reattach(&env, &alice, &chan, &m, &[&att]).await;
    media(&env).rows().drop_use(&uses[0]).await.unwrap();

    // The refreshed use survives, and the sweeper's removal, guarded on
    // the `claims` it read, does not happen.
    assert_eq!(holders(&env, id(&att)).await, std::slice::from_ref(&holder));
    assert!(
        !media(&env)
            .rows()
            .start_removal(id(&att), LIVE, read.claims)
            .await
            .unwrap()
    );

    // Later passes keep it as long as the message carries it: first the
    // use is young, then its holder holds the upload.
    assert_eq!(sweep_at(&env, 11 * 60 + 1).await.removed, 0);
    assert!(served(&env, &att).await);
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!((swept.visited, swept.removed), (1, 0));
    assert!(served(&env, &att).await);
    assert_eq!(holders(&env, id(&att)).await, [holder]);
    assert_eq!(row(&env, id(&att)).await.unwrap().sweep_at, 0);
}

#[tokio::test]
async fn a_release_after_the_sweeper_read_is_not_cancelled() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "a.png").await;
    let m1 = post(&env, &alice, &chan, carrying(&[&att])).await;
    let m2 = post(&env, &alice, &chan, carrying(&[&att])).await;

    // Past its pending day the sweeper reads the upload and finds both
    // messages hold it…
    at(&env, 25 * HOUR);
    let read = row(&env, id(&att)).await.unwrap();
    assert_eq!(held_by(&env, &att).await, [true, true]);

    // …then m2 is deleted, which releases the upload, before the
    // sweeper's "held: no visit until a release" write lands.
    delete(&env, &alice, &chan, &m2).await;
    let released = row(&env, id(&att)).await.unwrap();
    assert!(released.sweep_at > 0);
    assert!(
        !media(&env)
            .rows()
            .set_sweep_at(id(&att), read.claims, 0)
            .await
            .unwrap()
    );
    assert_eq!(
        row(&env, id(&att)).await.unwrap().sweep_at,
        released.sweep_at
    );

    // So the next pass visits it: m2's stale use goes, m1's holds.
    let swept = sweep_at(&env, 25 * HOUR + 11 * 60).await;
    assert_eq!((swept.visited, swept.removed), (1, 0));
    assert_eq!(holders(&env, id(&att)).await, [format!("m {}", id(&m1))]);

    // Once m1 goes too, nothing holds it, and it is removed.
    at(&env, 25 * HOUR + 12 * 60);
    delete(&env, &alice, &chan, &m1).await;
    let swept = sweep_at(&env, 25 * HOUR + 23 * 60).await;
    assert_eq!(swept.removed, 1);
    assert!(removed(&env, &att).await);
}

/// A memory store whose deletes fail for the keys of the uploads named.
#[derive(Default)]
struct FlakyStore {
    inner: MemoryStore,
    failing: Mutex<HashSet<String>>,
}

impl FlakyStore {
    fn fail(&self, upload_id: &str, on: bool) {
        let mut failing = self.failing.lock().unwrap();
        if on {
            failing.insert(upload_id.to_owned());
        } else {
            failing.remove(upload_id);
        }
    }

    fn fails(&self, key: &str) -> bool {
        let failing = self.failing.lock().unwrap();
        failing
            .iter()
            .any(|id| key.starts_with(&format!("media/{id}/")))
    }
}

impl ObjectStore for FlakyStore {
    fn put<'a>(&'a self, key: &'a str, bytes: bytes::Bytes, ct: &'a str) -> StoreFuture<'a, ()> {
        self.inner.put(key, bytes, ct)
    }
    fn get<'a>(
        &'a self,
        key: &'a str,
        range: Option<std::ops::RangeInclusive<u64>>,
    ) -> StoreFuture<'a, Option<ObjectBody>> {
        self.inner.get(key, range)
    }
    fn delete<'a>(&'a self, key: &'a str) -> StoreFuture<'a, ()> {
        if self.fails(key) {
            return Box::pin(async { Err(StoreError::Unavailable("down".to_owned())) });
        }
        self.inner.delete(key)
    }
}

#[tokio::test]
async fn an_object_the_store_fails_to_delete_does_not_hold_up_the_rest() {
    let (env, store, alice) = flaky_env().await;
    // The stuck upload comes due first, so it is visited first.
    let stuck = png(&env, &alice, "stuck.png").await;
    at(&env, 1);
    let fine = png(&env, &alice, "fine.png").await;
    let other = png(&env, &alice, "other.png").await;
    store.fail(id(&stuck), true);

    // The pass logs the failure, leaves that upload removing and due, and
    // removes the others.
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!((swept.removed, swept.failed), (2, 1), "{swept:?}");
    assert!(removed(&env, &fine).await);
    assert!(removed(&env, &other).await);
    let left = row(&env, id(&stuck)).await.unwrap();
    assert_eq!(left.state, "removing");
    assert_eq!(left.sweep_at, unix(25 * HOUR + 60));
    assert!(!served(&env, &stuck).await);

    // Still failing: retried once its minute is up, and still left.
    let swept = sweep_at(&env, 25 * HOUR + 60).await;
    assert_eq!((swept.visited, swept.failed), (1, 1));

    // Once the store recovers, the retry after that finishes it.
    store.fail(id(&stuck), false);
    let swept = sweep_at(&env, 25 * HOUR + 180).await;
    assert_eq!((swept.removed, swept.failed), (1, 0));
    assert!(removed(&env, &stuck).await);
    assert_eq!(json!(store.inner.keys()), json!([]));
}

/// `secs` after [`SIGNED_AT`], in unix seconds, leaving the clock alone.
fn unix(secs: i64) -> i64 {
    SIGNED_AT.unix_timestamp() + secs
}

/// A provider storing media in a [`FlakyStore`], with alice.
async fn flaky_env() -> (Env, Arc<FlakyStore>, Party) {
    let store = Arc::new(FlakyStore::default());
    let env = env_with(EnvOptions {
        media_store: Some(store.clone()),
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    (env, store, alice)
}

#[tokio::test]
async fn a_removal_that_keeps_failing_backs_off_and_never_starves_newer_uploads() {
    let (env, store, alice) = flaky_env().await;
    let stuck = png(&env, &alice, "stuck.png").await;
    at(&env, 1);
    let first = png(&env, &alice, "first.png").await;
    at(&env, 2);
    let second = png(&env, &alice, "second.png").await;
    store.fail(id(&stuck), true);
    let m = media(&env);

    // Passes with room for one visit each, as a pass with more removals
    // failing than `MAX_VISITS` would be. The stuck upload is the oldest
    // due, so the first visits it, and its removal fails.
    let swept = m.sweep_visiting(at(&env, 25 * HOUR + 2), 1).await.unwrap();
    assert_eq!(
        (swept.visited, swept.removed, swept.failed),
        (1, 0, 1),
        "{swept:?}"
    );
    let left = row(&env, id(&stuck)).await.unwrap();
    assert_eq!(left.state, "removing");
    assert_eq!(left.removal_failures, Some(1));
    assert_eq!(left.sweep_at, unix(25 * HOUR + 2 + 60));

    // Put off by a minute, it no longer comes first: the next passes
    // remove the newer uploads.
    let swept = m.sweep_visiting(at(&env, 25 * HOUR + 3), 1).await.unwrap();
    assert_eq!((swept.removed, swept.failed), (1, 0), "{swept:?}");
    assert!(removed(&env, &first).await);
    let swept = m.sweep_visiting(at(&env, 25 * HOUR + 4), 1).await.unwrap();
    assert_eq!((swept.removed, swept.failed), (1, 0), "{swept:?}");
    assert!(removed(&env, &second).await);

    // Nothing is due until its minute is up; then it is retried, fails
    // again, and is put off twice as long.
    assert_eq!(sweep_at(&env, 25 * HOUR + 61).await.visited, 0);
    let swept = sweep_at(&env, 25 * HOUR + 62).await;
    assert_eq!((swept.visited, swept.failed), (1, 1), "{swept:?}");
    let left = row(&env, id(&stuck)).await.unwrap();
    assert_eq!(left.removal_failures, Some(2));
    assert_eq!(left.sweep_at, unix(25 * HOUR + 62 + 120));

    // The backoff's write is guarded: one based on a row read before
    // another write changed it does not undo that write.
    let rows = m.rows();
    assert!(
        rows.set_sweep_at(id(&stuck), left.claims, unix(25 * HOUR + 100))
            .await
            .unwrap()
    );
    assert!(
        !rows
            .defer_removal(&left, unix(25 * HOUR + 99))
            .await
            .unwrap()
    );
    let now = row(&env, id(&stuck)).await.unwrap();
    assert_eq!(
        (now.sweep_at, now.removal_failures),
        (unix(25 * HOUR + 100), Some(2))
    );
    // Nor does one whose `claims` no longer match the row's.
    let mut other_claims = now.clone();
    other_claims.claims += 1;
    assert!(
        !rows
            .defer_removal(&other_claims, unix(25 * HOUR + 99))
            .await
            .unwrap()
    );
    // Nor one on an upload that is no longer being removed.
    let set_state = |state: &str| {
        Ql::new("Upload.filter(.upload_id == ")
            .str(id(&stuck))
            .raw(").update({ state: ")
            .str(state)
            .raw(" })")
    };
    env.state
        .db
        .write_one_object(&set_state("live"))
        .await
        .unwrap();
    assert!(
        !rows
            .defer_removal(&now, unix(25 * HOUR + 99))
            .await
            .unwrap()
    );
    env.state
        .db
        .write_one_object(&set_state("removing"))
        .await
        .unwrap();
    let unchanged = row(&env, id(&stuck)).await.unwrap();
    assert_eq!(
        (unchanged.sweep_at, unchanged.removal_failures),
        (unix(25 * HOUR + 100), Some(2))
    );

    // Once the store recovers, the retry removes it.
    store.fail(id(&stuck), false);
    let swept = sweep_at(&env, 25 * HOUR + 100).await;
    assert_eq!((swept.removed, swept.failed), (1, 0), "{swept:?}");
    assert!(removed(&env, &stuck).await);
    assert_eq!(json!(store.inner.keys()), json!([]));
}
