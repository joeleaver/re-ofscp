//! Lost answers (design section 13, "Tests" 3; sections 5a and 6): every
//! write of every operation of the table (`common/protocol.rs`), from each
//! start, is lost on its way through a proxy (`common/proxy.rs`) in each
//! of three ways: it lands and its answer is lost; it never reaches the
//! database; or it reaches it late, after the operation answered and after
//! a gap of one more operation (every operation of the table, the sweeper,
//! or none). For each:
//!
//! - the answer is section 6's: a row write or a fence proven by a
//!   re-read goes on as if nothing was lost, unproven it is `503`; the
//!   commit, the owner's nickname, settling and D2 are always `503`; W5
//!   and D3 change no answer (`common/lost.rs`);
//! - the lost write was sent once (5a.3): one copy of its text reached
//!   the database if it landed, none if it never did (`Proxy::lose_nth`
//!   loses the first copy of its text, so any other is one sent again
//!   after its outcome was lost);
//! - every member it concerns is announced (6a): on success, those of
//!   them the operation alone announced; on `503` after a statement that
//!   can change what a reader sees, its members (the group, for D2);
//! - and the run is judged and I8 checked as in the stall suites.
//!
//! All of it runs in CI: no sampling.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use common::lost::{Heard, Kind, announces, expected, is_write, kind, must_hear};
use common::protocol::{Answer, CATALOGUE, How, Log, Op, Scene, Start, World, holdable, perform};
use common::protocol_judge::{judge, unstuck};
use common::protocol_table::{AT_ONCE, Tally};
use common::proxy::{Loss, Proxy};
use futures_util::StreamExt as _;
use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;

/// Proxies to reuse, each with nothing armed and nothing late.
#[derive(Default)]
struct Proxies(Mutex<Vec<(Proxy, Arc<Db>)>>);

impl Proxies {
    async fn take(&self, world: &World) -> (Proxy, Arc<Db>) {
        let reused = self.0.lock().unwrap().pop();
        match reused {
            Some(p) => p,
            None => {
                let proxy = Proxy::new(&world.env.state.config.rhypedb_addr).await;
                let db = Arc::new(Db::new(DbConfig::new(proxy.addr())));
                (proxy, db)
            }
        }
    }

    fn give(&self, p: (Proxy, Arc<Db>)) {
        self.0.lock().unwrap().push(p);
    }
}

fn groups_over(world: &World, db: &Arc<Db>) -> Arc<Groups> {
    Arc::new(Groups::new(
        world.env.state.config.domain.clone(),
        db.clone(),
        world.env.clock.clone(),
    ))
}

/// An operation run alone: its writes in order (each text once, as
/// `Proxy::lose_nth` counts them), its answer, what it announced.
struct Alone {
    writes: Vec<String>,
    answer: Answer,
    heard: Heard,
}

async fn alone(world: &World, proxies: &Proxies, start: Start, op: Op) -> Alone {
    let scene = Scene::new(world, start).await;
    let (proxy, db) = proxies.take(world).await;
    let groups = groups_over(world, &db);
    let mut rx = groups.subscribe_changes();
    let mark = proxy.sent_count();
    let answer = perform(groups.clone(), scene.clone(), op).await;
    groups.flush().await;
    let mut writes: Vec<String> = Vec::new();
    for text in proxy.sent_from(mark) {
        if is_write(&text) && !writes.contains(&text) {
            writes.push(text);
        }
    }
    proxies.give((proxy, db));
    let heard = Heard::drain(&mut rx, &scene);
    Alone {
        writes,
        answer,
        heard,
    }
}

/// One write of one operation lost one way.
#[derive(Debug, Clone, Copy)]
struct Case {
    start: Start,
    op: Op,
    /// Which write of the operation's (from 1).
    write: usize,
    kind: Kind,
    loss: Loss,
    /// Run between the loss and a late delivery.
    gap: Option<Op>,
}

impl std::fmt::Display for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?}: {} with its write {} ({:?}) lost as {:?}",
            self.start, self.op, self.write, self.kind, self.loss
        )?;
        if let Some(g) = self.gap {
            write!(f, ", then {g}")?;
        }
        Ok(())
    }
}

/// Why a try did not count: the operation went another way than alone,
/// or answered other than section 6 says. Other runs go on over the same
/// database: their writes may stay contended past this run's repeats
/// (`409`), and their sweeps expire this run's pending and leaving rows
/// at any moment (a legitimate strike: the sweeper may run at any time).
/// So such a case is tried twice among the others, then (if it diverged
/// both times) three more times with nothing else running, where nothing
/// strikes it; diverging there fails it. The tries made again, and the
/// cases left to the quiet round, are printed.
const DIVERGED: &str = "diverged";

/// Try `c` up to `tries` times: `None` once it ran (passed, or a failure
/// recorded in `tally`), else why the last try diverged.
async fn run(
    world: &World,
    proxies: &Proxies,
    c: Case,
    alone: &Alone,
    tally: &Tally,
    tries: usize,
    again: &AtomicUsize,
) -> Option<String> {
    let mut last = String::new();
    for n in 0..tries {
        if n > 0 {
            again.fetch_add(1, Ordering::Relaxed);
        }
        match attempt(world, proxies, c, alone).await {
            Ok(()) => {
                tally.runs.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Err(why) if why.starts_with(DIVERGED) => last = why,
            Err(why) => {
                tally.runs.fetch_add(1, Ordering::Relaxed);
                tally.failures.lock().unwrap().push(format!("{c}: {why}"));
                return None;
            }
        }
    }
    Some(last)
}

async fn attempt(world: &World, proxies: &Proxies, c: Case, alone: &Alone) -> Result<(), String> {
    let scene = Scene::new(world, c.start).await;
    let (proxy, db) = proxies.take(world).await;
    let groups = groups_over(world, &db);
    let mut rx = groups.subscribe_changes();
    let mark = proxy.sent_count();
    proxy.lose_nth(c.write, c.loss, is_write);
    let mut log = Log::default();
    let began = log.tick();
    let answer = perform(groups.clone(), scene.clone(), c.op).await;
    log.ended(c.op, How::Whole, began, answer.clone());
    groups.flush().await;
    let heard = Heard::drain(&mut rx, &scene);
    let Some(taken) = proxy.taken() else {
        // Not returned to the pool: its loss is still armed.
        return Err(format!(
            "{DIVERGED}: it answered {answer} before that write"
        ));
    };
    if kind(&taken) != c.kind {
        proxy.deliver_late().await;
        proxies.give((proxy, db));
        let alone_kinds: Vec<Kind> = alone.writes.iter().map(|t| kind(t)).collect();
        return Err(format!(
            "{DIVERGED}: that write was {:?} (alone: {alone_kinds:?})",
            kind(&taken)
        ));
    }
    if let Some(op) = c.gap {
        let began = log.tick();
        let a = perform(world.groups(), scene.clone(), op).await;
        log.ended(op, How::Whole, began, a);
    }
    proxy.deliver_late().await;
    let sent = proxy.sent_from(mark);
    proxies.give((proxy, db));
    let want = expected(c.op, c.kind, c.loss, &alone.answer);
    if answer != want {
        return Err(format!(
            "{DIVERGED}: answered {answer}, not {want} (alone: {})",
            alone.answer
        ));
    }
    let copies = sent.iter().filter(|t| **t == taken).count();
    let landed = usize::from(c.loss != Loss::Request);
    if copies != landed {
        return Err(format!(
            "{copies} copies of the lost write reached the database"
        ));
    }
    let need = match answer {
        // What the operation alone announced of whom it concerns: the
        // rest (a settle on the way, say) another run's sweep may have
        // done first.
        Answer::Ok => Heard {
            members: c
                .op
                .concerned()
                .into_iter()
                .filter(|w| alone.heard.members.contains(w))
                .collect(),
            group: alone.heard.group,
        },
        Answer::Unknown if announces(c.kind) => must_hear(c.op, c.kind),
        _ => Heard::default(),
    };
    if !heard.covers(&need) {
        return Err(format!("announced {heard:?}, not all of {need:?}"));
    }
    judge(world, &scene, &log)
        .await
        .map_err(|why| format!("{} => {why}", log.line()))?;
    unstuck(world, &scene).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_write_lost_every_way() {
    let began = Instant::now();
    let world = World::new().await;
    let proxies = Proxies::default();
    let pairs: Vec<(Start, Op)> = Start::ALL
        .iter()
        .flat_map(|&s| holdable().into_iter().map(move |o| (s, o)))
        .collect();
    // One at a time, so that nothing else strikes them.
    let mut alones: Vec<((Start, Op), Alone)> = Vec::new();
    for (s, o) in pairs {
        alones.push(((s, o), alone(&world, &proxies, s, o).await));
    }
    let gaps: Vec<Option<Op>> = std::iter::once(None)
        .chain(CATALOGUE.iter().copied().map(Some))
        .collect();
    let mut cases = Vec::new();
    for (i, ((start, op), a)) in alones.iter().enumerate() {
        for (w, text) in a.writes.iter().enumerate() {
            let base = |loss, gap| {
                let kind = kind(text);
                (
                    i,
                    Case {
                        start: *start,
                        op: *op,
                        write: w + 1,
                        kind,
                        loss,
                        gap,
                    },
                )
            };
            cases.push(base(Loss::Answer, None));
            cases.push(base(Loss::Request, None));
            cases.extend(gaps.iter().map(|&g| base(Loss::Late, g)));
        }
    }
    eprintln!(
        "lost writes: {} operations alone, {} cases",
        alones.len(),
        cases.len()
    );
    let (tally, again) = (Tally::default(), AtomicUsize::new(0));
    let quiet = Mutex::new(Vec::new());
    futures_util::stream::iter(cases)
        .for_each_concurrent(AT_ONCE, |(i, c)| {
            let (world, proxies, tally, again, quiet) = (&world, &proxies, &tally, &again, &quiet);
            let a = &alones[i].1;
            async move {
                if run(world, proxies, c, a, tally, 2, again).await.is_some() {
                    quiet.lock().unwrap().push((i, c));
                }
            }
        })
        .await;
    let quiet = quiet.into_inner().unwrap();
    for &(i, c) in &quiet {
        if let Some(why) = run(&world, &proxies, c, &alones[i].1, &tally, 3, &again).await {
            tally
                .failures
                .lock()
                .unwrap()
                .push(format!("{c}: three quiet tries {why}"));
        }
    }
    eprintln!(
        "lost writes: {} tries made again; {} cases left to the quiet round",
        again.load(Ordering::Relaxed),
        quiet.len()
    );
    tally.report("lost writes", began);
}
