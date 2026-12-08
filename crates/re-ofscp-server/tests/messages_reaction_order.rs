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

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use common::groups::{
    Env, Party, create_channel, create_group, env_with_remotes, group_body, id, join, local,
};
use common::messages::{Chan, call};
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

struct World {
    /// Held, not read: dropping it stops the database under `messages`.
    _env: Env,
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
        let rec = Arc::new(Recorder::default());
        let messages = Arc::new(Messages::new(
            env.state.db.clone(),
            env.state.groups.clone(),
            Arc::new(NoUploads),
            rec.clone(),
            Arc::new(Quiet),
            env.clock.clone(),
        ));
        Self {
            _env: env,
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
