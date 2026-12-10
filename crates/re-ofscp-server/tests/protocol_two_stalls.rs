//! Two stalls (design section 13, "Tests" 2): X is held at one of its
//! statements, then Y at one of its own; then X ends and then Y, or Y and
//! then X. Each run is judged as in tests/protocol_one_stall.rs (I1 to
//! I10 as the stored state and the answers show them, then I8).
//!
//! The table is every gate of X by every gate of Y by both orders, from
//! each start (`common/protocol.rs`), X and Y each an operation of the
//! table but the sweeper: 98,996 layouts as of 2026-12-09, and 5,642,772
//! with one whole operation besides (the counts are printed).
//!
//! - [`two_stalls`] (CI): no whole operation besides; a fixed sample of
//!   [`SAMPLE`] layouts drawn by splitmix64 from [`SEED`].
//! - [`two_stalls_and_one_whole_sample`] (by name; nightly): one whole operation
//!   (or the sweeper) before Y is held, while both are held, or between
//!   the two ends; [`WIDE_SAMPLE`] layouts of that table, or one shard
//!   of them when `PROTOCOL_SHARD` is `<index>/<count>` ([`Shard`]).
//!
//! Y's gates are counted on Y alone; with X held first Y may end sooner.
//! Such a layout runs with Y whole and is counted, and the count printed.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use common::protocol::{CATALOGUE, How, Log, Op, Start, World, holdable};
use common::protocol_judge::{judge, unstuck};
use common::protocol_table::{AT_ONCE, Gate, Shard, Tally, expect_size, gates_of, sample, to_gate};
use common::stall::{Gates, Reached, stall};
use futures_util::StreamExt as _;

const SEED: u64 = 0x0f5c_0002;
/// Layouts of the CI sample.
const SAMPLE: usize = 7_000;
/// Layouts of the sample with a whole operation (by name).
const WIDE_SAMPLE: usize = 60_000;
/// The table's layouts with no whole operation besides (as of 2026-12-09).
const LAYOUTS: usize = 98_996;
/// The table's layouts with one whole operation besides (as of 2026-12-10).
const WIDE_LAYOUTS: usize = 5_642_772;

/// Where a whole operation runs: before Y is held, while both are, or
/// between the two ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    BeforeY,
    BothHeld,
    Between,
}

#[derive(Debug, Clone, Copy)]
struct Layout {
    x: Gate,
    y: Gate,
    x_first: bool,
    whole: Option<(Place, Op)>,
}

impl std::fmt::Display for Layout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let first = if self.x_first { "X" } else { "Y" };
        write!(
            f,
            "X = {}; Y = {} at query {}; {first} ends first",
            self.x, self.y.op, self.y.gate
        )?;
        if let Some((p, op)) = self.whole {
            write!(f, "; {op} {p:?}")?;
        }
        Ok(())
    }
}

/// Every layout, by number: the gate pairs of each start in turn, each
/// with both orders and each of `wholes`.
struct Table {
    by_start: Vec<Vec<Gate>>,
    wholes: Vec<Option<(Place, Op)>>,
}

impl Table {
    fn per_pair(&self) -> usize {
        2 * self.wholes.len()
    }

    fn len(&self) -> usize {
        let pairs: usize = self.by_start.iter().map(|g| g.len() * g.len()).sum();
        pairs * self.per_pair()
    }

    fn layout(&self, mut i: usize) -> Layout {
        for gs in &self.by_start {
            let here = gs.len() * gs.len() * self.per_pair();
            if i >= here {
                i -= here;
                continue;
            }
            let (pair, rest) = (i / self.per_pair(), i % self.per_pair());
            return Layout {
                x: gs[pair / gs.len()],
                y: gs[pair % gs.len()],
                x_first: rest % 2 == 0,
                whole: self.wholes[rest / 2],
            };
        }
        unreachable!("layout number out of range")
    }
}

async fn run(world: &World, gates: &Gates, l: Layout, tally: &Tally, y_past: &AtomicUsize) {
    let head = l.to_string();
    let ops = [l.x.op, l.y.op].into_iter().chain(l.whole.map(|w| w.1));
    let turn = world.turn(ops).await;
    let Some((scene, x)) = to_gate(world, gates, l.x, &head, tally).await else {
        return;
    };
    let groups = world.groups();
    let mut log = Log::default();
    let bx = log.tick();
    let whole = |log: &mut Log, place: Place| {
        let (groups, scene) = (groups.clone(), scene.clone());
        let op = l.whole.filter(|w| w.0 == place).map(|w| w.1);
        let began = log.tick();
        async move {
            match op {
                Some(op) => Some((
                    op,
                    began,
                    common::protocol::perform(groups, scene, op).await,
                )),
                None => None,
            }
        }
    };
    if let Some((op, b, a)) = whole(&mut log, Place::BeforeY).await {
        log.ended(op, How::Whole, b, a);
    }
    let by = log.tick();
    let y = match stall(&world.env, gates, &scene, l.y.op, l.y.gate).await {
        Reached::At(s) => Some(s),
        Reached::Ended(a, _) => {
            y_past.fetch_add(1, Ordering::Relaxed);
            log.ended(l.y.op, How::Whole, by, a);
            None
        }
    };
    if let Some((op, b, a)) = whole(&mut log, Place::BothHeld).await {
        log.ended(op, How::Whole, b, a);
    }
    let at = format!(
        "X at «{}», Y at «{}»",
        x.text,
        y.as_ref().map_or("", |s| s.text.as_str())
    );
    let (x_op, y_op) = (l.x.op, l.y.op);
    let mut x = Some(x);
    let mut y = y;
    for turn in 0..2 {
        let x_now = (turn == 0) == l.x_first;
        if x_now {
            if let Some(s) = x.take() {
                let a = s.release(gates).await;
                log.ended(x_op, How::Held(l.x.gate), bx, a);
            }
        } else if let Some(s) = y.take() {
            let a = s.release(gates).await;
            log.ended(y_op, How::Held(l.y.gate), by, a);
        }
        if turn == 0
            && let Some((op, b, a)) = whole(&mut log, Place::Between).await
        {
            log.ended(op, How::Whole, b, a);
        }
    }
    groups.flush().await;
    tally.runs.fetch_add(1, Ordering::Relaxed);
    let judged = match judge(world, &scene, &log).await {
        Ok(_) => unstuck(world, &Arc::clone(&scene), turn).await,
        Err(why) => Err(why),
    };
    if let Err(why) = judged {
        tally
            .failures
            .lock()
            .unwrap()
            .push(format!("{head} ({at}): {} => {why}", log.line()));
    }
}

/// `budget` layouts of the table with `wholes`, drawn from `seed`; of
/// those, `shard`'s. The table must come to `layouts` ([`expect_size`]).
async fn suite(
    name: &str,
    wholes: Vec<Option<(Place, Op)>>,
    (budget, seed): (usize, u64),
    (shard, layouts): (Shard, usize),
) {
    let began = Instant::now();
    let world = World::new().await;
    let gates = Gates::default();
    let ops = holdable();
    let mut by_start = Vec::new();
    for start in Start::ALL {
        by_start.push(gates_of(&world, &gates, &[start], &ops).await);
    }
    let table = Table { by_start, wholes };
    expect_size(name, table.len(), layouts);
    let picked = sample(table.len(), budget, seed);
    let of = picked.len();
    let picked = shard.take(picked);
    let running = picked.len();
    eprintln!(
        "{name}: {} layouts; {of} picked, running {running} ({shard})",
        table.len()
    );
    let (tally, y_past) = (Tally::default(), AtomicUsize::new(0));
    futures_util::stream::iter(picked)
        .for_each_concurrent(AT_ONCE, |i| {
            let (world, gates, tally, y_past) = (&world, &gates, &tally, &y_past);
            let l = table.layout(i);
            async move {
                run(world, gates, l, tally, y_past).await;
                tally.done_one(name, running, began);
            }
        })
        .await;
    eprintln!(
        "{name}: {} layouts ran Y whole (it ended before its gate)",
        y_past.load(Ordering::Relaxed)
    );
    tally.report(name, began);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_stalls() {
    suite(
        "two stalls",
        vec![None],
        (SAMPLE, SEED),
        (Shard::WHOLE, LAYOUTS),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn two_stalls_and_one_whole_sample() {
    let wholes = [Place::BeforeY, Place::BothHeld, Place::Between]
        .into_iter()
        .flat_map(|p| CATALOGUE.iter().map(move |&op| Some((p, op))))
        .collect();
    let name = "two stalls and one whole";
    let shard = (Shard::from_env(), WIDE_LAYOUTS);
    suite(name, wholes, (WIDE_SAMPLE, SEED ^ 1), shard).await;
}
