//! Writes that land under a guest's name after its upgrade
//! (docs/decisions/0032, *Writes that land late*): the fence re-keys
//! them, and nothing an upgrade does waits for a queue to drain or a
//! connection to close, nor is a crashed upgrade held back by finished
//! ones.

mod common;

use axum::http::StatusCode;
use common::groups::join;
use common::read_markers::{connect, scopes};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use common::accounts::EnvOptions;
use common::upgrade::{
    PASSWORD, account, handle_of, merge, say, setup, setup_with, stage, unguarded,
};
use re_ofscp_server::accounts::Disabled;
use re_ofscp_server::db::Ql;
use re_ofscp_server::notifications::background::Job;
use re_ofscp_server::signing::{KeyFuture, KeyResolver, Requester, StaticKeys};
use re_ofscp_server::upgrade::record::{self, Kind, Record, Stage};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades, tombstone};
use re_ofscp_types::Actor;
use serde_json::{Value, json};
use tokio::sync::Notify;

fn merge_record(guest: &str, target: &str, stage: Stage) -> Record {
    Record {
        guest: guest.to_owned(),
        kind: Kind::Merge,
        target: target.to_owned(),
        stage,
        password_hash: String::new(),
        display_name: None,
        invite_hash: None,
    }
}

/// How many rows `q` finds.
async fn count(env: &common::groups::Env, q: Ql) -> usize {
    env.state.db.fetch::<Value>(&q).await.unwrap().len()
}

#[tokio::test]
async fn an_upgrade_settles_while_the_notification_queue_is_kept_busy() {
    let (env, _alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let queue = env.state.notifications.background();
    // Work stays queued for as long as the test runs.
    let _hold = queue.hold();
    queue
        .enqueue(Job {
            channel_id: chan.c.clone(),
            group_id: chan.g.clone(),
            message_id: "msg_never_handled".to_owned(),
        })
        .await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    let settling = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        Upgrades::resume_stale(&env.state, later),
    )
    .await
    .expect("settling does not wait for the queue");
    assert_eq!(settling.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    assert_eq!(queue.unfinished(), 1, "the queue was busy throughout");
}

#[tokio::test]
async fn a_crashed_rekeying_upgrade_is_resumed_however_many_are_settling() {
    let (env, _alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let g1 = say(&env, &guest, &chan, "before the crash", None).await;
    let now = env.state.verifier.now();
    // More settling records than a sweep takes, older than the crashed
    // upgrade's.
    for i in 0..30 {
        let rec = merge_record(&format!("guest_settling{i}"), "bob", Stage::Settling);
        record::create(&env.state.db, &rec, now).await.unwrap();
    }
    let g = handle_of(&guest);
    env.state.accounts.store.freeze_guest(g).await.unwrap();
    record::create(&env.state.db, &merge_record(g, "bob", Stage::Rekeying), now)
        .await
        .unwrap();

    let later = now + RESUME_AFTER_SECS + 1;
    Upgrades::resume_stale(&env.state, later).await.unwrap();
    // One sweep finished it: the guest is gone, its message bob's.
    assert_eq!(stage(&env, g).await, Some(Stage::Settling));
    assert!(
        env.state
            .accounts
            .store
            .find_user(g)
            .await
            .unwrap()
            .is_none()
    );
    let mine = Ql::new("Message.filter(.message_id == ")
        .str(&g1)
        .raw(" && .author == \"bob@providera.com\")");
    assert_eq!(count(&env, mine).await, 1);
}

#[tokio::test]
async fn a_guest_connection_open_across_the_merge_is_closed_and_holds_nothing_up() {
    let (env, _alice, _chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let mut live = connect(&env, &guest).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    // Settled at once, whether or not the connection has gone yet.
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    let (code, _) = live.closed().await;
    assert_eq!(code, 4003);
}

/// Resolves through the provider's own keys (set once it is built), but
/// holds the first lookup after [`HeldOnce::arm`] once it has read the
/// key, until released: a handshake that verified before what follows.
#[derive(Default)]
struct HeldOnce {
    inner: OnceLock<Arc<dyn KeyResolver>>,
    armed: AtomicBool,
    entered: Notify,
    release: Notify,
}

impl HeldOnce {
    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }
}

impl KeyResolver for HeldOnce {
    fn resolve<'a>(
        &'a self,
        actor: &'a Actor,
        key_id: &'a str,
        fresh: bool,
        requester: &'a Requester,
    ) -> KeyFuture<'a> {
        Box::pin(async move {
            let inner = self.inner.get().expect("set once the provider is built");
            let resolved = inner.resolve(actor, key_id, fresh, requester).await;
            if self.armed.swap(false, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            resolved
        })
    }
}

#[tokio::test]
async fn a_guest_handshake_verified_before_the_merge_and_registered_after_is_closed() {
    let keys = Arc::new(HeldOnce::default());
    let opts = EnvOptions {
        remote: Some(StaticKeys::default()),
        keys: Some(keys.clone()),
        ..Default::default()
    };
    let (env, _alice, _chan, guest) = setup_with(opts, |env| {
        let own: Arc<dyn KeyResolver> = env.state.accounts.keys.clone();
        assert!(keys.inner.set(own).is_ok());
    })
    .await;
    let _bob = account(&env, "bob").await;
    // A handshake reads the access epoch, then verifies: held here with
    // the guest's key read, before the freeze.
    keys.arm();
    let mut late =
        common::ws::Client::connect(common::ws::serve(env.app.clone()).await, "10.0.0.2").await;
    let at = common::harness::SIGNED_AT.unix_timestamp();
    late.answer_challenge("providera.com", &guest.actor, &guest.key_id, &guest.key, at)
        .await;
    keys.entered.notified().await;
    // The merge freezes the guest, closes its connections (moving the
    // epoch) and deletes it with its keys, all while the handshake waits.
    let before = env.state.ws.access_epoch();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert!(env.state.ws.access_epoch() > before);
    // Registered after every `revoke_actor`, the connection is closed only
    // because the moved epoch makes it check its key again, and finds it
    // gone: never acknowledged.
    keys.release.notify_one();
    let (code, events) = late.closed().await;
    assert_eq!(code, 4003);
    assert!(
        events.iter().all(|e| e["type"] != "authenticated"),
        "{events:?}"
    );
}

/// A read marker of `owner` in `scope` at message `m`, written the way the
/// read-marker store writes one: declaring the actor it stores.
fn late_marker(owner: &str, scope: &str, m: &str, now: i64) -> Ql {
    Ql::new("ReadMarker.create({ key: ")
        .str(&format!("{owner} {scope}"))
        .raw(", owner: ")
        .actor(owner)
        .raw(", scope_id: ")
        .str(scope)
        .raw(", message_id: ")
        .str(m)
        .raw(", n: 1, own: 0, updated_at: ")
        .unix_seconds(now)
        .raw(" })")
}

#[tokio::test]
async fn a_write_naming_the_guest_after_its_upgrade_settled_is_re_keyed_by_the_fence() {
    let (env, _alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    join(&env, &chan.g, &bob, "member").await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
    // What remains of the guest: its tombstone.
    let t = tombstone::find(&env.state.db, handle_of(&guest))
        .await
        .unwrap()
        .expect("a tombstone");
    assert_eq!((t.kind, t.target.as_str()), (Kind::Merge, "bob"));
    // Discard what earlier writes noted: only the late one counts here.
    Upgrades::fence_pending(&env.state).await.unwrap();

    // A request verified as the guest long before writes its marker now.
    let late = late_marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    unguarded(&env, &late).await;
    assert_eq!(Upgrades::fence_pending(&env.state).await.unwrap(), 1);

    let left = Ql::new("ReadMarker.filter(.owner == ")
        .str(&guest.actor)
        .raw(")");
    assert_eq!(count(&env, left).await, 0);
    let got = scopes(&env, &bob).await;
    let entry = got.iter().find(|s| s["scopeId"] == chan.c).unwrap();
    assert_eq!(entry["lastReadMessageId"], json!(g1), "{got:?}");
    // The fence left the record settling, for one more sweeper pass once
    // idle (a write noted on a failed round trip may land later still);
    // that pass removes it.
    assert_eq!(stage(&env, handle_of(&guest)).await, Some(Stage::Settling));
    assert_eq!(Upgrades::resume_stale(&env.state, later).await.unwrap(), 1);
    assert_eq!(stage(&env, handle_of(&guest)).await, None);
}

#[tokio::test]
async fn the_fence_leaves_a_guest_that_was_never_upgraded_alone() {
    let (env, _alice, chan, guest) = setup().await;
    let g1 = say(&env, &guest, &chan, "g1", None).await;
    Upgrades::fence_pending(&env.state).await.unwrap();
    let mark = late_marker(&guest.actor, &chan.c, &g1, env.state.verifier.now());
    env.state.db.execute(&mark).await.unwrap();
    assert_eq!(Upgrades::fence_pending(&env.state).await.unwrap(), 0);
    let mine = Ql::new("ReadMarker.filter(.owner == ")
        .str(&guest.actor)
        .raw(")");
    assert_eq!(count(&env, mine).await, 1);
}

#[tokio::test]
async fn a_disable_of_a_guest_merged_meanwhile_finds_it_gone() {
    let (env, _alice, _chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let accounts = &env.state.accounts;
    // An admin's disable, read before the merge, lands after it.
    let user = accounts
        .store
        .find_user(handle_of(&guest))
        .await
        .unwrap()
        .unwrap();
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(
        accounts.disable_account(&user, 0).await.unwrap(),
        Disabled::Gone
    );
}
