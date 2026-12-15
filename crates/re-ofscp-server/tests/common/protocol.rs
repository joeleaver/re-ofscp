//! The generated concurrency suites of the group-ownership protocol
//! (docs/decisions/0020; tests/protocol_*.rs): a small group, the
//! operations that change who belongs to it and who owns it, and what each
//! answered. `protocol_judge.rs` judges the state they leave; `stall.rs`
//! stops one of them between two of its statements.
//!
//! Every run has a group and three actors of its own, so many runs share
//! one database and run at once. The sweeper is the exception: its
//! statements read and write every group of the database, so a run with
//! one has the database to itself ([`Turn`]).

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use re_ofscp_server::db::{Db, DbConfig, Ql};
use re_ofscp_server::groups::Groups;
use re_ofscp_server::groups::joining::Joined;
use re_ofscp_server::groups::ops::GroupError;
use re_ofscp_types::Actor;
use re_ofscp_types::groups::GroupCreateRequest;
use serde_json::json;
use tokio::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::groups::{Env, env_with_remotes};
use super::harness::SIGNED_AT;
use super::legacy;

/// When the sweeper runs: a day on, so every pending and leaving row has
/// outlived its time to live.
pub fn sweep_at() -> i64 {
    SIGNED_AT.unix_timestamp() + 86_400
}

/// One of a run's three actors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Who {
    A,
    B,
    C,
}

impl Who {
    pub const ALL: [Who; 3] = [Who::A, Who::B, Who::C];

    fn index(self) -> usize {
        self as usize
    }
}

/// An operation of the table. The first actor is the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    /// Hand the group to the second (`PATCH` of their role to `owner`).
    T(Who, Who),
    /// Remove the second.
    K(Who, Who),
    /// Leave.
    L(Who),
    /// Make the second an `admin`.
    E(Who, Who),
    /// Set one's own nickname (a fresh one each time).
    Nk(Who),
    /// Join (the group is open).
    J(Who),
    /// Delete the group.
    D(Who),
    /// One sweeper pass, a day on.
    Sweep,
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Op::T(x, y) => write!(f, "T({x:?},{y:?})"),
            Op::K(x, y) => write!(f, "K({x:?},{y:?})"),
            Op::L(x) => write!(f, "L({x:?})"),
            Op::E(x, y) => write!(f, "E({x:?},{y:?})"),
            Op::Nk(x) => write!(f, "Nk({x:?})"),
            Op::J(x) => write!(f, "J({x:?})"),
            Op::D(x) => write!(f, "D({x:?})"),
            Op::Sweep => write!(f, "Sweep"),
        }
    }
}

impl Op {
    /// Whom it changes: announced when it takes effect, or may have.
    pub fn concerned(self) -> Vec<Who> {
        match self {
            Op::T(x, y) => vec![x, y],
            Op::K(_, y) | Op::E(_, y) => vec![y],
            Op::L(x) | Op::Nk(x) | Op::J(x) => vec![x],
            Op::D(_) | Op::Sweep => vec![],
        }
    }

    /// A removal of whom.
    pub fn removes(self) -> Option<Who> {
        match self {
            Op::K(_, y) => Some(y),
            Op::L(x) => Some(x),
            _ => None,
        }
    }
}

use Who::{A, B, C};

/// The operations of the table (design section 13, "Tests" 1): transfers
/// both ways, removals, a leave, a role edit, a nickname and a join of
/// each actor, a delete by each owner, and the sweeper.
pub const CATALOGUE: [Op; 19] = [
    Op::T(A, B),
    Op::T(B, A),
    Op::K(A, B),
    Op::K(B, A),
    Op::K(A, C),
    Op::L(A),
    Op::L(B),
    Op::L(C),
    Op::E(A, B),
    Op::E(A, C),
    Op::Nk(A),
    Op::Nk(B),
    Op::Nk(C),
    Op::J(A),
    Op::J(B),
    Op::J(C),
    Op::D(A),
    Op::D(B),
    Op::Sweep,
];

/// The operations that may be held: all but the sweeper, whose statements
/// read every group of the database.
pub fn holdable() -> Vec<Op> {
    CATALOGUE
        .iter()
        .copied()
        .filter(|o| *o != Op::Sweep)
        .collect()
}

/// What a run's group looks like before any operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Start {
    /// A created it and has no row; B is a member; C is outside.
    Fresh,
    /// B created it and handed it to A: A owns it with a dormant row, B is
    /// an `admin`.
    Handed,
    /// Rows the release before versions left: A's stray row and B's, both
    /// without a version, B's marked by an old transfer.
    Old,
    /// As `Old`, with the old release's transfer to B committed and never
    /// finished: B owns it, A keeps an `admin` row.
    Unsettled,
}

impl Start {
    pub const ALL: [Start; 4] = [Start::Fresh, Start::Handed, Start::Old, Start::Unsettled];
}

/// What an operation answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Ok,
    /// `403`, `404` or `409`: no effect, and never one.
    Refused(u16),
    /// `503`: the effect is unknown.
    Unknown,
    /// Anything else (`400`, a busy pool, a panic, a hang): always wrong.
    Bad(String),
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::Ok => f.write_str("ok"),
            Answer::Refused(s) => write!(f, "{s}"),
            Answer::Unknown => f.write_str("503"),
            Answer::Bad(why) => write!(f, "BAD({why})"),
        }
    }
}

impl Answer {
    /// It took effect, or may have.
    pub fn may_have_acted(&self) -> bool {
        matches!(self, Answer::Ok | Answer::Unknown)
    }
}

/// What `r`, an operation's result, answered.
pub fn answer<T>(r: Result<T, GroupError>) -> Answer {
    match r {
        Ok(_) => Answer::Ok,
        Err(GroupError::NotFound(_)) => Answer::Refused(404),
        Err(GroupError::Forbidden(_)) => Answer::Refused(403),
        Err(GroupError::Conflict(_)) => Answer::Refused(409),
        Err(GroupError::Unknown(_)) => Answer::Unknown,
        Err(
            e @ (GroupError::Busy
            | GroupError::OverShare
            | GroupError::RateLimited(_)
            | GroupError::Slow
            | GroupError::Invalid(_)),
        ) => Answer::Bad(e.to_string()),
    }
}

/// The database every run shares, and a provider over it.
pub struct World {
    pub env: Env,
    /// A larger pool than the provider's, for the operations run whole.
    pub db: Arc<Db>,
    /// Whose turn it is ([`Turn`]).
    turns: RwLock<()>,
}

/// A run's turn at the database, held from its scene's setup until its
/// last operation has ended (I8's included, [`super::protocol_judge::unstuck`]).
///
/// The sweeper's statements are database-wide, and it runs a day on
/// ([`sweep_at`]): run beside other runs, it would expire their pending
/// and leaving rows mid-operation, settle their old release's transfers
/// and purge their deleting groups. Each of those is a legal strike, so
/// nothing would fail, but a join struck so answers `409` and the run
/// shows less than it claims. So a run with a sweep has the database to
/// itself, and every other run shares it with the rest but the sweeping
/// ones. Rows that ended runs left are the sweeper's to take.
pub enum Turn<'w> {
    /// Beside other runs, none of them sweeping.
    Shared(RwLockReadGuard<'w, ()>),
    /// Alone.
    Alone(RwLockWriteGuard<'w, ()>),
}

impl World {
    pub async fn new() -> Self {
        let env = env_with_remotes(&[]).await;
        let mut config = DbConfig::new(
            env.state.config.rhypedb_addr.clone(),
            env.state.config.domain.clone(),
        );
        config.pool_size = 32;
        let db = Arc::new(Db::new(config));
        Self {
            env,
            db,
            turns: RwLock::new(()),
        }
    }

    /// The turn a run of `ops` needs, once it is free: the database to
    /// itself if one of them is the sweeper, else a share of it. A run
    /// holds one turn at a time.
    pub async fn turn(&self, ops: impl IntoIterator<Item = Op>) -> Turn<'_> {
        if ops.into_iter().any(|o| o == Op::Sweep) {
            Turn::Alone(self.turns.write().await)
        } else {
            Turn::Shared(self.turns.read().await)
        }
    }

    /// A provider's groups of its own over the shared pool: its tasks are
    /// the run's alone ([`Groups::flush`]).
    pub fn groups(&self) -> Arc<Groups> {
        Arc::new(Groups::new(
            self.env.state.config.domain.clone(),
            self.db.clone(),
            self.env.clock.clone(),
        ))
    }
}

static RUNS: AtomicU64 = AtomicU64::new(0);
static NICKS: AtomicU64 = AtomicU64::new(0);

/// A run's group and actors, as [`Start`] set them up.
#[derive(Debug, Clone)]
pub struct Scene {
    pub gid: String,
    pub start: Start,
    actors: [Actor; 3],
}

impl Scene {
    pub async fn new(world: &World, start: Start) -> Arc<Self> {
        let n = RUNS.fetch_add(1, Ordering::Relaxed);
        let actors = ["a", "b", "c"]
            .map(|h| Actor::parse_canonical(&format!("p{h}{n}@providera.com")).unwrap());
        let groups = world.groups();
        let env = &world.env;
        let now = SIGNED_AT.unix_timestamp();
        let [a, b, _] = &actors;
        let gid = match start {
            Start::Fresh => {
                let gid = create(&groups, a).await;
                settled(|| groups.add_member(&gid, b, "member", now)).await;
                gid
            }
            Start::Handed => {
                let gid = create(&groups, b).await;
                settled(|| groups.add_member(&gid, a, "member", now)).await;
                settled(|| groups.change_role(b, &gid, a, Ok("owner"))).await;
                gid
            }
            Start::Old | Start::Unsettled => {
                let gid = create(&groups, a).await;
                old_row(env, &gid, a, "admin", now).await;
                old_row(env, &gid, b, "member", now).await;
                let old = format!("xfr_{n}");
                let joined = legacy::mark(env, &gid, b, &old).await;
                if start == Start::Unsettled {
                    let read = env.state.groups.store.group(&gid).await.unwrap().unwrap();
                    let handed = legacy::commit(env, &read, b, joined, &old, now).await;
                    assert!(handed.is_some(), "the old release's commit missed");
                }
                gid
            }
        };
        groups.flush().await;
        Arc::new(Self { gid, start, actors })
    }

    pub fn actor(&self, w: Who) -> &Actor {
        &self.actors[w.index()]
    }

    /// Which of the three `actor` is.
    pub fn who(&self, actor: &Actor) -> Option<Who> {
        Who::ALL.into_iter().find(|w| self.actor(*w) == actor)
    }

    /// Who created the group: an owner by any other way came by transfer.
    pub fn creator(&self) -> Who {
        match self.start {
            Start::Handed => B,
            _ => A,
        }
    }

    /// Who owns it before any operation.
    pub fn first_owner(&self) -> Who {
        match self.start {
            Start::Fresh | Start::Handed | Start::Old => A,
            Start::Unsettled => B,
        }
    }

    /// The role `w`'s row has before any operation, if it is a membership
    /// (not the owner's dormant one).
    pub fn first_role(&self, w: Who) -> Option<&'static str> {
        match (self.start, w) {
            (Start::Fresh | Start::Old, B) => Some("member"),
            (Start::Handed, B) | (Start::Unsettled, A) => Some("admin"),
            _ => None,
        }
    }
}

/// Run a setup step until it succeeds: on a database this busy, a write
/// can stay contended past its repeats, and is then `409`, having done
/// nothing (design section 5a.4).
async fn settled<T, F: Future<Output = Result<T, GroupError>>>(step: impl Fn() -> F) -> T {
    for _ in 0..20 {
        match step().await {
            Err(GroupError::Conflict(_)) => tokio::task::yield_now().await,
            done => return done.unwrap(),
        }
    }
    panic!("a setup step stayed contended")
}

/// An active row as the release before versions wrote it: no version, no
/// join id. Written active at once: never a pending row for the sweeper
/// to expire.
async fn old_row(env: &Env, gid: &str, actor: &Actor, role: &str, now: i64) {
    let q = Ql::new("Membership.create({ key: ")
        .str(&format!("{gid} {actor}"))
        .raw(", group_id: ")
        .str(gid)
        .raw(", actor: ")
        .actor(&actor.to_string())
        .raw(", role: ")
        .str(role)
        .raw(", status: \"active\", joined_at: ")
        .unix_seconds(now)
        .raw(", updated_at: ")
        .unix_seconds(now)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

async fn create(groups: &Groups, owner: &Actor) -> String {
    let body = json!({ "name": "G", "tier": "public", "joinPolicy": "open" });
    let req: GroupCreateRequest = serde_json::from_value(body).unwrap();
    let now = SIGNED_AT.unix_timestamp();
    settled(|| groups.create_group(owner, req.clone(), now))
        .await
        .id
}

/// Run `op` of `scene` on `groups` in a task of its own, so a panic is an
/// answer ([`Answer::Bad`]) rather than the end of the run.
pub async fn perform(groups: Arc<Groups>, scene: Arc<Scene>, op: Op) -> Answer {
    let task = tokio::spawn(async move { act(&groups, &scene, op).await });
    match task.await {
        Ok(a) => a,
        Err(e) => Answer::Bad(format!("the operation's task failed: {e}")),
    }
}

async fn act(groups: &Groups, s: &Scene, op: Op) -> Answer {
    let g = s.gid.as_str();
    match op {
        Op::T(x, y) => answer(
            groups
                .change_role(s.actor(x), g, s.actor(y), Ok("owner"))
                .await,
        ),
        Op::K(x, y) => answer(groups.kick(s.actor(x), g, s.actor(y)).await),
        Op::L(x) => answer(groups.leave(s.actor(x), g).await),
        Op::E(x, y) => answer(
            groups
                .change_role(s.actor(x), g, s.actor(y), Ok("admin"))
                .await,
        ),
        Op::Nk(x) => {
            let nick = format!("nick{}", NICKS.fetch_add(1, Ordering::Relaxed));
            let who = s.actor(x);
            answer(groups.set_display_name(who, g, who, Ok(Some(&nick))).await)
        }
        Op::J(x) => match groups.join(s.actor(x), g, b"").await {
            Ok(Joined::Member(_) | Joined::Already(_)) => Answer::Ok,
            Ok(Joined::Requested(_)) => Answer::Bad("an open group took a request".to_owned()),
            Err(e) => answer::<()>(Err(e)),
        },
        Op::D(x) => answer(groups.delete_group(s.actor(x), g).await),
        Op::Sweep => match groups.sweep(sweep_at()).await {
            Ok(_) => Answer::Ok,
            Err(e) => Answer::Bad(format!("the sweeper failed: {e}")),
        },
    }
}

/// How an operation of a run ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Run to its end.
    Whole,
    /// Held at a statement while others ran, then let go.
    Held(usize),
    /// Cut off at a statement for good: that one and every later one
    /// failed without reaching the database.
    Cut(usize),
}

/// One operation of a run: what it answered, and when it began and ended
/// among the run's others.
#[derive(Debug, Clone)]
pub struct Record {
    pub op: Op,
    pub how: How,
    pub answer: Answer,
    pub began: u32,
    pub ended: u32,
}

/// A run's operations, in the order they ended.
#[derive(Debug, Default, Clone)]
pub struct Log {
    pub records: Vec<Record>,
    clock: u32,
}

impl Log {
    /// The next instant.
    pub fn tick(&mut self) -> u32 {
        self.clock += 1;
        self.clock
    }

    /// `op`, begun at `began`, ended now with `answer`.
    pub fn ended(&mut self, op: Op, how: How, began: u32, answer: Answer) {
        let ended = self.tick();
        self.records.push(Record {
            op,
            how,
            answer,
            began,
            ended,
        });
    }

    /// Each operation and its answer, for a trace.
    pub fn line(&self) -> String {
        let each = self.records.iter().map(|r| {
            let how = match r.how {
                How::Whole => String::new(),
                How::Held(k) => format!(" held@{k}"),
                How::Cut(k) => format!(" cut@{k}"),
            };
            format!("{}{how}={}", r.op, r.answer)
        });
        each.collect::<Vec<_>>().join(", ")
    }
}

/// The legible part of a query as the proxy saw it (its frame's header
/// left out), shortened.
pub fn legible(raw: &str) -> String {
    let text: String = raw.chars().filter(|c| !c.is_control()).collect();
    let at = [
        "Group.",
        "Membership.",
        "Channel",
        "GroupClaim",
        "Invite",
        "JoinRequest",
    ]
    .iter()
    .filter_map(|t| text.find(t))
    .min()
    .unwrap_or(0);
    text[at..].chars().take(110).collect()
}
