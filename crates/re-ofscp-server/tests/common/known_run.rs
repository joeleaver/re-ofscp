//! A run of the tests of known failures by name (tests/protocol_known*.rs):
//! one group of the protocol suites' kind (`protocol.rs`), its operations
//! logged as they end, and the state they leave judged as the generated
//! suites judge it (`protocol_judge.rs`), I8 included.

use std::sync::Arc;

use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;
use re_ofscp_server::groups::model::StoredGroup;

use super::known::{At, Stepped, begin_through, op_at};
use super::protocol::{Answer, How, Log, Op, Scene, Start, Who, World, perform};
use super::protocol_judge::{Snapshot, judge, unstuck};
use super::proxy::Proxy;

/// A held operation of a run, and when it began.
pub struct Held {
    pub op: Op,
    pub began: u32,
    pub stepped: Stepped,
}

/// A run: its world, its group, and what its operations answered.
pub struct Run {
    pub world: World,
    pub scene: Arc<Scene>,
    pub log: Log,
}

impl Run {
    pub async fn new(start: Start) -> Self {
        let world = World::new().await;
        let scene = Scene::new(&world, start).await;
        Self {
            world,
            scene,
            log: Log::default(),
        }
    }

    /// The key of `w`'s row of the run's group, as queries name it.
    pub fn key(&self, w: Who) -> String {
        format!("{} {}", self.scene.gid, self.scene.actor(w))
    }

    /// Run `op` to its end, alone.
    pub async fn whole(&mut self, op: Op) -> Answer {
        let began = self.log.tick();
        let groups = self.world.groups();
        let answer = perform(groups.clone(), self.scene.clone(), op).await;
        groups.flush().await;
        self.log.ended(op, How::Whole, began, answer.clone());
        answer
    }

    /// Run `op` to its end, alone, over `groups` (a provider whose link
    /// is a proxy, [`Self::over`]).
    pub async fn whole_over(&mut self, groups: &Arc<Groups>, op: Op) -> Answer {
        let began = self.log.tick();
        let answer = perform(groups.clone(), self.scene.clone(), op).await;
        groups.flush().await;
        self.log.ended(op, How::Whole, began, answer.clone());
        answer
    }

    /// A proxy of the run's database (`proxy.rs`).
    pub async fn proxy(&self) -> Proxy {
        Proxy::new(&self.world.env.state.config.rhypedb_addr).await
    }

    /// A provider of the run's database whose link is `proxy`.
    pub fn over(&self, proxy: &Proxy) -> Arc<Groups> {
        Arc::new(Groups::new(
            self.world.env.state.config.domain.clone(),
            Arc::new(Db::new(DbConfig::new(
                proxy.addr(),
                self.world.env.state.config.domain.clone(),
            ))),
            self.world.env.clock.clone(),
        ))
    }

    /// Start `op` and hold it at the first query `at` names (`what`).
    pub async fn hold(&mut self, op: Op, what: &str, at: At) -> Held {
        let began = self.log.tick();
        let stepped = op_at(&self.world.env, &self.scene, op, what, at).await;
        Held { op, began, stepped }
    }

    /// As [`Self::hold`], its queries going on through `proxy`, which may
    /// lose or refuse them.
    pub async fn hold_through(&mut self, proxy: &Proxy, op: Op, what: &str, at: At) -> Held {
        let began = self.log.tick();
        let scene = self.scene.clone();
        let env = &self.world.env;
        let mut stepped = begin_through(env, proxy.addr(), &op.to_string(), move |g| {
            perform(g, scene, op)
        })
        .await;
        stepped.to(what, at).await;
        Held { op, began, stepped }
    }

    /// Let `held` go and log its answer.
    pub async fn release(&mut self, held: Held) -> Answer {
        let answer = held.stepped.release().await;
        self.log
            .ended(held.op, How::Held(0), held.began, answer.clone());
        answer
    }

    /// Cut `held` off where it waits, for good, and log its answer.
    pub async fn cut(&mut self, held: Held) -> Answer {
        let answer = held.stepped.cut().await;
        self.log
            .ended(held.op, How::Cut(0), held.began, answer.clone());
        answer
    }

    /// The group and its rows as stored.
    pub async fn snapshot(&self) -> Snapshot {
        let store = &self.world.env.state.groups.store;
        Snapshot::read(store, &self.scene).await.unwrap()
    }

    /// The group as stored (`None` once it is gone).
    pub async fn group(&self) -> Option<StoredGroup> {
        let store = &self.world.env.state.groups.store;
        store.group(&self.scene.gid).await.unwrap()
    }

    /// The state left, judged (I1 to I10 as the generated suites read
    /// them), then I8 from it. Panics with the run's log on a violation.
    pub async fn judged(&self) -> Snapshot {
        let judged = judge(&self.world, &self.scene, &self.log).await;
        let s = judged.unwrap_or_else(|why| panic!("{}: {why}", self.log.line()));
        // The run's world is its own: only I8's sweep needs the turn.
        let turn = self.world.turn([]).await;
        let unstuck = unstuck(&self.world, &self.scene, turn).await;
        unstuck.unwrap_or_else(|why| panic!("{}: {why}", self.log.line()));
        s
    }

    /// Assert each operation's answer, in the order they ended.
    pub fn answered(&self, expected: &[(Op, Answer)]) {
        let got: Vec<(Op, Answer)> = self
            .log
            .records
            .iter()
            .map(|r| (r.op, r.answer.clone()))
            .collect();
        assert_eq!(got, expected, "{}", self.log.line());
    }
}
