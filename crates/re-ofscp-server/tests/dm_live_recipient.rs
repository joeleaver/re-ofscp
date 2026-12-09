//! A direct conversation's live event reaches its recipient's every
//! connection even when the recorded pair cannot be read (§7.4
//! *Real-time*; `ws/dm_recipient.rs`). The pair lookup is replaced by one
//! that fails or finds nothing; the recipient is then found among the
//! connected actors by deriving the `dmId`, so a connection subscribed to
//! nothing still gets the event, and nobody else does. A remote recipient
//! is its own provider's to deliver to, connected here or not.

mod common;

use std::sync::Arc;

use common::groups::{Env, Party, env_with_remotes, local, remote};
use futures_util::future::BoxFuture;
use ofscp_core::DmId;
use ofscp_core::ws::TypingState;
use re_ofscp_server::db::DbError;
use re_ofscp_server::messages::{Fanout, Live, Scope};
use re_ofscp_server::ws::live::{DmPairs, HubFanout};
use re_ofscp_server::ws::registry::Admitted;
use re_ofscp_types::Actor;
use tokio::sync::mpsc;

/// What the stand-in pair lookup answers.
#[derive(Clone, Copy)]
enum Lookup {
    Fails,
    FindsNone,
}

struct Pairs(Lookup);

impl DmPairs for Pairs {
    fn pair<'a>(&'a self, _: &'a DmId) -> BoxFuture<'a, Result<Option<[Actor; 2]>, DbError>> {
        let answer = match self.0 {
            Lookup::Fails => Err(DbError::Unavailable("the test's database is down".into())),
            Lookup::FindsNone => Ok(None),
        };
        Box::pin(async move { answer })
    }
}

struct Scene {
    env: Env,
    alice: Party,
    bob: Party,
    carol: Party,
    fanout: HubFanout,
    /// Kept alive: the fan-out holds it weakly.
    _pairs: Arc<dyn DmPairs>,
}

impl Scene {
    async fn new(lookup: Lookup) -> Self {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let bob = local(&env, "bob").await;
        let carol = local(&env, "carol").await;
        let fanout = HubFanout::new(env.state.groups.clone());
        fanout.attach(&env.state.ws);
        let pairs: Arc<dyn DmPairs> = Arc::new(Pairs(lookup));
        fanout.attach_dms(&pairs);
        Self {
            env,
            alice,
            bob,
            carol,
            fanout,
            _pairs: pairs,
        }
    }

    /// A connection of `who`, from `client`, subscribed to nothing.
    fn connect(&self, who: &Party, client: &str) -> mpsc::Receiver<Arc<str>> {
        let registry = self.env.state.ws.registry();
        let Admitted { id, events, .. } = registry.admit(client).unwrap();
        registry.authenticate(id, &who.id(), client).unwrap();
        events
    }

    /// Alice starts typing to Bob: a `dm.typing` for Bob's inbox.
    async fn alice_types(&self) {
        self.alice_types_to(&self.bob).await;
    }

    /// Alice starts typing to `to`.
    async fn alice_types_to(&self, to: &Party) {
        let dm_id = ofscp_core::dm_id(&self.alice.id(), &to.id());
        let live = Live::dm_typing(&dm_id, &self.alice.id(), TypingState::Start);
        self.fanout.deliver(&Scope::dm(dm_id), live, None).await;
    }
}

/// The types of the events queued on `events`.
fn kinds(events: &mut mpsc::Receiver<Arc<str>>) -> Vec<String> {
    let mut out = Vec::new();
    while let Ok(t) = events.try_recv() {
        let v: serde_json::Value = serde_json::from_str(&t).unwrap();
        out.push(v["type"].as_str().unwrap_or_default().to_owned());
    }
    out
}

async fn reaches_only_the_recipient(lookup: Lookup) {
    let s = Scene::new(lookup).await;
    let mut bob_phone = s.connect(&s.bob, "c1");
    let mut bob_laptop = s.connect(&s.bob, "c2");
    let mut carol = s.connect(&s.carol, "c3");
    let mut alice = s.connect(&s.alice, "c4");

    s.alice_types().await;

    assert_eq!(kinds(&mut bob_phone), ["dm.typing"]);
    assert_eq!(kinds(&mut bob_laptop), ["dm.typing"]);
    assert!(kinds(&mut carol).is_empty());
    assert!(kinds(&mut alice).is_empty());
}

#[tokio::test]
async fn a_failed_pair_read_still_reaches_the_recipients_connections() {
    reaches_only_the_recipient(Lookup::Fails).await;
}

#[tokio::test]
async fn a_missing_pair_still_reaches_the_recipients_connections() {
    reaches_only_the_recipient(Lookup::FindsNone).await;
}

#[tokio::test]
async fn with_the_recipient_offline_no_one_else_is_sent_it() {
    let s = Scene::new(Lookup::Fails).await;
    let mut carol = s.connect(&s.carol, "c3");
    let mut alice = s.connect(&s.alice, "c4");

    s.alice_types().await;

    assert!(kinds(&mut carol).is_empty());
    assert!(kinds(&mut alice).is_empty());
}

#[tokio::test]
async fn a_remote_recipient_connected_here_is_left_to_its_provider() {
    let s = Scene::new(Lookup::Fails).await;
    let rob = remote("rob", "providerb.example");
    let mut rob_here = s.connect(&rob, "c5");
    let mut bob = s.connect(&s.bob, "c1");

    s.alice_types_to(&rob).await;

    assert!(kinds(&mut rob_here).is_empty());
    assert!(kinds(&mut bob).is_empty());
}
