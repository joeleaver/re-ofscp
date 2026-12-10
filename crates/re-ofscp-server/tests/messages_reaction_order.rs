//! The answer to a repeated reaction add, or to a remove that removed
//! nothing, is ordered on the requester's connection as a change found at
//! the moment its state was read (§7.1 *Reactions*, "Order";
//! lost-conn/ofscp#63, Q104). Both the read and the answer happen under the
//! channel's lock, through the fan-out, so a change made to the channel
//! meanwhile is delivered wholly before the answer or wholly after it.
//!
//! The message operations here run over a real rhypedb-server with a
//! recording fan-out whose delivery a test can hold: a delivery runs with
//! the channel's lock held, so while one is held no other operation on the
//! channel can read or answer.
//!
//! An add also checks for the tombstone under that lock (decision 0017),
//! so an add racing a delete never stores a reaction, nor answers one,
//! after the delete's `message.deleted`.
//!
//! Across processes that lock orders nothing. There an add takes the
//! reaction counter only from a live message, and reads the message again
//! once the reaction is written, taking the reaction back if it is now a
//! tombstone. The tests stand in "the other process" with a second set of
//! message operations (its own locks) on the same database, and force its
//! delete between two of the add's statements through a proxy that holds
//! the add's queries (`common::gated`).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use common::gated::Gated;
use common::groups::{
    Env, Party, create_channel, create_group, env_with_remotes, group_body, id, join, local,
};
use common::messages::{Chan, call};
use ofscp_core::LocalId;
use re_ofscp_server::db::Db;
use re_ofscp_server::messages::fanout::FanoutFuture;
use re_ofscp_server::messages::model::StoredMessage;
use re_ofscp_server::messages::uploads::NoUploads;
use re_ofscp_server::messages::{
    Added, Deleted, Fanout, Live, MessageError, Messages, Notify, NotifyFuture, Origin, Scope,
};
use re_ofscp_server::ws::ConnId;
use re_ofscp_types::Actor;
use serde_json::json;
use tokio::sync::{Notify as Signal, oneshot};

/// How long an operation that must wait gets to (wrongly) finish.
const QUIET: Duration = Duration::from_millis(300);

/// A fan-out that records what it is handed, in order, and can hold the
/// next delivery until released.
#[derive(Default)]
struct Recorder {
    log: Mutex<Vec<String>>,
    hold: Mutex<Option<oneshot::Receiver<()>>>,
    entered: Signal,
}

impl Recorder {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// Hold the next delivery; send on the returned sender to release it.
    fn hold_next(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        *self.hold.lock().unwrap() = Some(rx);
        tx
    }
}

fn entry(how: &str, live: &Live) -> String {
    let data = live.data();
    let key = data["reaction"]["key"]
        .as_str()
        .or(data["key"].as_str())
        .unwrap_or("");
    format!("{how} {} {key}", live.kind())
}

impl Fanout for Recorder {
    fn deliver<'a>(
        &'a self,
        _scope: &'a Scope,
        live: Live,
        _origin: Option<&'a Origin>,
    ) -> FanoutFuture<'a> {
        Box::pin(async move {
            self.log.lock().unwrap().push(entry("deliver", &live));
            let held = self.hold.lock().unwrap().take();
            if let Some(release) = held {
                self.entered.notify_one();
                let _ = release.await;
            }
        })
    }

    fn answer(&self, _scope: &Scope, live: Live, origin: &Origin) {
        self.log.lock().unwrap().push(format!(
            "{} to {}",
            entry("answer", &live),
            origin.correlation_id
        ));
    }
}

struct Quiet;

impl Notify for Quiet {
    fn message_created(self: Arc<Self>, _: StoredMessage, _: Option<Actor>) -> NotifyFuture {
        Box::pin(async {})
    }
}

/// The message operations of one provider process over `db`: its own
/// channel locks, and a fan-out recording what it delivers.
fn process(env: &Env, db: Arc<Db>) -> (Arc<Messages>, Arc<Recorder>) {
    let rec = Arc::new(Recorder::default());
    let messages = Arc::new(Messages::new(
        db,
        env.state.groups.clone(),
        Arc::new(NoUploads),
        rec.clone(),
        Arc::new(Quiet),
        env.clock.clone(),
    ));
    (messages, rec)
}

struct World {
    /// Dropping it stops the database under `messages`.
    env: Env,
    mia: Party,
    chan: Chan,
    message: String,
    rec: Arc<Recorder>,
    messages: Arc<Messages>,
}

impl World {
    /// mia holding the `heart` reaction on a message, or not.
    async fn new(holding_heart: bool) -> Self {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let mia = local(&env, "mia").await;
        let g = id(&create_group(&env, &alice, group_body("G", "public")).await);
        let c =
            id(&create_channel(&env, &alice, &g, json!({"type": "text", "tier": "public"})).await);
        join(&env, &g, &mia, "member").await;
        let chan = Chan { g, c };
        let body =
            json!({"clientMessageId": "m1", "content": {"mime": "text/plain", "text": "hi"}});
        let (s, m) = call(&env, Some(&mia), "POST", &chan.messages(), Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{m}");
        let message = id(&m);
        if holding_heart {
            let path = chan.reaction(&message, "heart");
            let (s, _) = call(&env, Some(&mia), "PUT", &path, Some(json!({}))).await;
            assert_eq!(s, StatusCode::CREATED);
        }
        let (messages, rec) = process(&env, env.state.db.clone());
        Self {
            env,
            mia,
            chan,
            message,
            rec,
            messages,
        }
    }

    fn origin(id: &str) -> Origin {
        Origin {
            conn: ConnId(7),
            correlation_id: id.to_owned(),
        }
    }

    /// mia adds reaction `key` in a task of its own.
    fn add(&self, key: &'static str, origin: Option<Origin>) -> tokio::task::JoinHandle<Added> {
        let (messages, mia) = (self.messages.clone(), self.mia.id());
        let (g, c, m) = (
            self.chan.g.clone(),
            self.chan.c.clone(),
            self.message.clone(),
        );
        tokio::spawn(async move {
            let put = Default::default();
            messages
                .add_reaction(&mia, &g, &c, &m, key, Ok(&put), origin.as_ref())
                .await
                .unwrap()
        })
    }

    /// mia adds reaction `key` in a task of its own, which may be refused.
    fn try_add(
        &self,
        key: &'static str,
        origin: Option<Origin>,
    ) -> tokio::task::JoinHandle<Result<Added, MessageError>> {
        self.try_add_in(self.messages.clone(), key, origin)
    }

    /// [`Self::try_add`], through `messages`.
    fn try_add_in(
        &self,
        messages: Arc<Messages>,
        key: &'static str,
        origin: Option<Origin>,
    ) -> tokio::task::JoinHandle<Result<Added, MessageError>> {
        let mia = self.mia.id();
        let (g, c, m) = (
            self.chan.g.clone(),
            self.chan.c.clone(),
            self.message.clone(),
        );
        tokio::spawn(async move {
            let put = Default::default();
            messages
                .add_reaction(&mia, &g, &c, &m, key, Ok(&put), origin.as_ref())
                .await
        })
    }

    /// mia, its author, deletes the message in a task of its own.
    fn delete(&self) -> tokio::task::JoinHandle<Deleted> {
        let (messages, mia) = (self.messages.clone(), self.mia.id());
        let (g, c, m) = (
            self.chan.g.clone(),
            self.chan.c.clone(),
            self.message.clone(),
        );
        tokio::spawn(async move { messages.delete(&mia, &g, &c, &m, None).await.unwrap() })
    }

    /// mia removes reaction `key` in a task of its own.
    fn remove(&self, key: &'static str, origin: Option<Origin>) -> tokio::task::JoinHandle<bool> {
        let (messages, mia) = (self.messages.clone(), self.mia.id());
        let (g, c, m) = (
            self.chan.g.clone(),
            self.chan.c.clone(),
            self.message.clone(),
        );
        tokio::spawn(async move {
            messages
                .remove_reaction(&mia, &g, &c, &m, key, origin.as_ref())
                .await
                .unwrap()
        })
    }

    /// Start a change to the channel (mia adds `star`) and hold its
    /// delivery, so it keeps the channel's lock. Returns its release.
    async fn change_in_flight(&self) -> (oneshot::Sender<()>, tokio::task::JoinHandle<Added>) {
        let release = self.rec.hold_next();
        let change = self.add("star", None);
        self.rec.entered.notified().await;
        (release, change)
    }
}

#[tokio::test]
async fn a_repeated_add_is_answered_in_turn_with_the_channels_changes() {
    let w = World::new(true).await;
    let (release, change) = w.change_in_flight().await;
    let repeat = w.add("heart", Some(World::origin("c1")));
    tokio::time::sleep(QUIET).await;
    assert!(
        !repeat.is_finished(),
        "the repeat read its state while a change was in flight"
    );
    assert_eq!(w.rec.log(), ["deliver reaction.added star"]);
    release.send(()).unwrap();
    assert!(matches!(change.await.unwrap(), Added::New(_)));
    let Added::Existing(r) = repeat.await.unwrap() else {
        panic!("mia already held the reaction");
    };
    assert_eq!(r.key, "heart");
    assert_eq!(
        w.rec.log(),
        [
            "deliver reaction.added star",
            "answer reaction.added heart to c1"
        ]
    );
    // Over REST there is no connection to answer: nothing is sent.
    assert!(matches!(
        w.add("heart", None).await.unwrap(),
        Added::Existing(_)
    ));
    assert_eq!(w.rec.log().len(), 2);
}

#[tokio::test]
async fn a_remove_of_nothing_is_answered_in_turn_with_the_channels_changes() {
    let w = World::new(false).await;
    let (release, change) = w.change_in_flight().await;
    let noop = w.remove("heart", Some(World::origin("c2")));
    tokio::time::sleep(QUIET).await;
    assert!(
        !noop.is_finished(),
        "the no-op read its state while a change was in flight"
    );
    release.send(()).unwrap();
    change.await.unwrap();
    assert!(!noop.await.unwrap(), "nothing was removed");
    assert_eq!(
        w.rec.log(),
        [
            "deliver reaction.added star",
            "answer reaction.removed heart to c2"
        ]
    );
    assert!(!w.remove("heart", None).await.unwrap());
    assert_eq!(w.rec.log().len(), 2);
}

#[tokio::test]
async fn an_add_that_read_the_message_before_its_delete_is_refused() {
    let w = World::new(false).await;
    // A change in flight holds the channel's lock. The delete, then the
    // add, read the live message and wait for the lock in that order
    // (tokio's mutex is fair), so the delete tombstones the message first.
    let (release, change) = w.change_in_flight().await;
    let delete = w.delete();
    tokio::time::sleep(QUIET).await;
    let add = w.try_add("heart", Some(World::origin("c3")));
    tokio::time::sleep(QUIET).await;
    assert!(!delete.is_finished() && !add.is_finished());
    release.send(()).unwrap();
    change.await.unwrap();
    assert!(matches!(delete.await.unwrap(), Deleted::Now));
    let refused = add.await.unwrap();
    assert!(
        matches!(refused, Err(MessageError::NotFound(_))),
        "an add after the delete took a reaction: {refused:?}"
    );
    assert_eq!(
        w.rec.log(),
        ["deliver reaction.added star", "deliver message.deleted "]
    );
}

impl World {
    /// Whether mia holds reaction `key` on the message, as stored.
    async fn stored(&self, key: &str) -> bool {
        let m = LocalId::new(&self.message).unwrap();
        self.messages
            .store()
            .reaction(&m, &self.mia.id(), key)
            .await
            .unwrap()
            .is_some()
    }

    /// mia adds `heart` in another process, whose query containing
    /// `needle` is held while this process (`self.messages`) deletes the
    /// message: the add must be refused, store nothing and announce
    /// nothing, and the delete stands alone. `taken` is how many reaction
    /// positions the message has handed out by then.
    async fn add_held_at_while_deleted(&self, needle: &'static str, taken: i64) {
        let mut gated = Gated::new(&self.env, needle).await;
        let (there, there_rec) = process(&self.env, gated.db.clone());
        let add = self.try_add_in(there, "heart", Some(World::origin("x1")));
        let held = gated.held().await;
        assert!(held.text().contains(needle), "{}", held.text());
        gated.hold(None);
        assert!(matches!(self.delete().await.unwrap(), Deleted::Now));
        drop(held);
        let refused = add.await.unwrap();
        assert!(
            matches!(refused, Err(MessageError::NotFound(_))),
            "an add the delete overtook took a reaction: {refused:?}"
        );
        assert!(
            !self.stored("heart").await,
            "a reaction added after the delete stayed on the tombstone"
        );
        assert_eq!(there_rec.log(), Vec::<String>::new());
        assert_eq!(self.rec.log(), ["deliver message.deleted "]);
        let now = self.messages.store().message(&self.chan.c, &self.message);
        let now = now.await.unwrap().unwrap();
        assert!(now.is_deleted());
        assert_eq!(now.reaction_seq, taken, "reaction positions handed out");
    }
}

#[tokio::test]
async fn a_delete_in_another_process_before_the_counter_is_taken_refuses_the_add() {
    let w = World::new(false).await;
    // The add read the live message; the delete lands before its
    // compare-and-set on the reaction counter, which then fails: a
    // tombstone hands out no reaction position.
    w.add_held_at_while_deleted("update({ reaction_seq", 0)
        .await;
}

#[tokio::test]
async fn a_delete_in_another_process_before_the_reaction_is_written_takes_it_back() {
    let w = World::new(false).await;
    // The add took its position; the delete lands before the reaction is
    // written, so only the add's second read of the message can see it.
    // The position stays taken, as a removed reaction's does.
    w.add_held_at_while_deleted("Reaction.create(", 1).await;
}

#[tokio::test]
async fn a_reaction_announced_before_a_delete_in_another_process_stays() {
    let w = World::new(false).await;
    // The add has read the message again and is announcing the reaction:
    // the reaction preceded the delete, and a tombstone keeps those
    // (decision 0017).
    let (there, there_rec) = process(&w.env, w.env.state.db.clone());
    let release = there_rec.hold_next();
    let add = w.try_add_in(there, "heart", None);
    there_rec.entered.notified().await;
    assert!(matches!(w.delete().await.unwrap(), Deleted::Now));
    release.send(()).unwrap();
    assert!(matches!(add.await.unwrap(), Ok(Added::New(_))));
    assert!(w.stored("heart").await);
    assert_eq!(there_rec.log(), ["deliver reaction.added heart"]);
    assert_eq!(w.rec.log(), ["deliver message.deleted "]);
}
