//! The table the stall suites run (design section 13, "Tests" 1 and 2;
//! the model's `gaps.rs`): which operation is held at which gate, what
//! runs in the gap, and how a table too large for CI is sampled. Runs go
//! many at once over one database.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use futures_util::StreamExt as _;

use super::protocol::{Answer, How, Log, Op, Scene, Start, World, perform};
use super::protocol_judge::{judge, unstuck};
use super::stall::{Gates, Reached, count, stall};

/// Runs at once.
pub const AT_ONCE: usize = 24;
/// The gates at which an operation in a gap may be cut off: its first
/// eight queries (the model's `cuts`).
pub const CUT_GATES: usize = 8;

/// An operation in a gap: run whole, or cut off for good at a gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elem {
    pub op: Op,
    pub cut: Option<usize>,
}

impl fmt::Display for Elem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.cut {
            None => write!(f, "{}", self.op),
            Some(k) => write!(f, "{} cut@{k}", self.op),
        }
    }
}

/// Every ordered sequence of `len` of `ops`, each whole, or at most one
/// of them (never the sweeper) cut off at one of its first `cuts` gates.
pub fn sequences(ops: &[Op], len: usize, cuts: usize) -> Vec<Vec<Elem>> {
    let whole: Vec<Elem> = ops.iter().map(|&op| Elem { op, cut: None }).collect();
    let cut: Vec<Elem> = ops
        .iter()
        .filter(|&&o| o != Op::Sweep)
        .flat_map(|&op| (1..=cuts).map(move |k| Elem { op, cut: Some(k) }))
        .collect();
    let mut seqs: Vec<Vec<Elem>> = vec![vec![]];
    for _ in 0..len {
        seqs = seqs
            .iter()
            .flat_map(|s| {
                let has_cut = s.iter().any(|e| e.cut.is_some());
                let more = whole.iter().chain(if has_cut { &[][..] } else { &cut[..] });
                more.map(move |e| [s.as_slice(), &[*e]].concat())
            })
            .collect();
    }
    seqs
}

/// An operation held at a gate, from a start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate {
    pub start: Start,
    pub op: Op,
    pub gate: usize,
}

impl fmt::Display for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?}: {} held at query {}",
            self.start, self.op, self.gate
        )
    }
}

/// Every gate of every operation of `ops` from every one of `starts`:
/// 1 to the number of queries it sends alone (counted, each start and
/// operation once, on a run of its own).
pub async fn gates_of(world: &World, gates: &Gates, starts: &[Start], ops: &[Op]) -> Vec<Gate> {
    let pairs: Vec<(Start, Op)> = starts
        .iter()
        .flat_map(|&s| ops.iter().map(move |&o| (s, o)))
        .collect();
    let counted: HashMap<(Start, Op), usize> = futures_util::stream::iter(pairs.clone())
        .map(|(start, op)| async move {
            let _turn = world.turn([op]).await;
            let scene = Scene::new(world, start).await;
            let (n, a) = count(&world.env, gates, &scene, op).await;
            assert!(
                !matches!(a, Answer::Bad(_)),
                "{start:?}: {op} alone answered {a}"
            );
            ((start, op), n)
        })
        .buffer_unordered(AT_ONCE)
        .collect()
        .await;
    pairs
        .into_iter()
        .flat_map(|(start, op)| {
            (1..=counted[&(start, op)]).map(move |gate| Gate { start, op, gate })
        })
        .collect()
}

/// `n` distinct numbers below `total`, the same each time for a `seed`
/// (splitmix64), in order; all of them if `n >= total`.
pub fn sample(total: usize, n: usize, seed: u64) -> Vec<usize> {
    if n >= total {
        return (0..total).collect();
    }
    let mut picked = BTreeSet::new();
    let mut x = seed;
    while picked.len() < n {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        picked.insert((z % total as u64) as usize);
    }
    picked.into_iter().collect()
}

/// One of `count` disjoint parts of a table's runs, numbered from 1, so
/// one table can be run by several jobs at once (.github/workflows/nightly.yml).
/// Every run of the table is in exactly one shard of a count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shard {
    pub index: usize,
    pub count: usize,
}

impl Shard {
    /// The whole table.
    pub const WHOLE: Shard = Shard { index: 1, count: 1 };

    /// From `PROTOCOL_SHARD` (`<index>/<count>`, e.g. `3/8`); the whole
    /// table when it is unset. Anything else panics: a mistyped shard must
    /// not quietly run the whole table, or none of it.
    pub fn from_env() -> Self {
        match std::env::var("PROTOCOL_SHARD") {
            Err(std::env::VarError::NotPresent) => Self::WHOLE,
            Ok(s) => Self::parse(&s).unwrap_or_else(|| {
                panic!("PROTOCOL_SHARD={s:?}: expected <index>/<count>, 1 <= index <= count")
            }),
            Err(e) => panic!("PROTOCOL_SHARD: {e}"),
        }
    }

    /// `<index>/<count>`, with 1 <= index <= count.
    pub fn parse(s: &str) -> Option<Self> {
        let (i, n) = s.trim().split_once('/')?;
        let (index, count) = (i.trim().parse().ok()?, n.trim().parse().ok()?);
        (1..=count)
            .contains(&index)
            .then_some(Shard { index, count })
    }

    /// This shard's part of `picked`: every `count`-th of them, from the
    /// `index`-th. Striding rather than cutting into blocks spreads each
    /// held operation and start, and so the cost, evenly over the shards.
    pub fn take(self, picked: Vec<usize>) -> Vec<usize> {
        picked
            .into_iter()
            .skip(self.index - 1)
            .step_by(self.count)
            .collect()
    }
}

impl fmt::Display for Shard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "shard {} of {}", self.index, self.count)
    }
}

/// Panics unless `name`'s table came to `expected` runs (or layouts).
/// Each job builds its table from the server's gates itself; were one
/// shard's table a different size from another's, they would slice
/// different samples, and runs would be skipped or run twice with nothing
/// to say so. Checked for whole tables too, so that a change to the gates
/// fails here and the counts the docs quote are updated with it.
pub fn expect_size(name: &str, total: usize, expected: usize) {
    assert_eq!(
        total, expected,
        "{name}: the table has {total} runs, not the {expected} expected; \
         update the count here and where the docs quote it"
    );
}

/// Runs between two progress lines ([`Tally::done_one`]).
const PROGRESS_EVERY: usize = 1_000;

/// What a suite's runs came to.
#[derive(Debug, Default)]
pub struct Tally {
    pub runs: AtomicUsize,
    /// Runs ended, judged or not (a gate never reached included).
    pub done: AtomicUsize,
    /// Operations in a gap that ended before the gate they were to be
    /// cut at: run whole instead.
    pub cut_past_end: AtomicUsize,
    pub failures: std::sync::Mutex<Vec<String>>,
}

impl Tally {
    /// Panic with the first failures, if any; else say what ran. With
    /// `PROTOCOL_FAILURES` set to a path, every failure is also written
    /// there, one per line.
    pub fn report(&self, name: &str, began: Instant) {
        let failures = self.failures.lock().unwrap();
        if let Some(path) = std::env::var_os("PROTOCOL_FAILURES") {
            let all = failures
                .iter()
                .map(|f| format!("{f}\n"))
                .collect::<String>();
            std::fs::write(&path, all).expect("write the failures");
        }
        let runs = self.runs.load(Ordering::Relaxed);
        let past = self.cut_past_end.load(Ordering::Relaxed);
        eprintln!(
            "{name}: {runs} runs in {:.1?}, {} failed; {past} cuts past an operation's end ran it whole",
            began.elapsed(),
            failures.len()
        );
        let shown: Vec<&String> = failures.iter().take(12).collect();
        assert!(
            failures.is_empty(),
            "{name}: {} of {runs} runs failed:\n{}",
            failures.len(),
            shown
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// Count a run as ended, and every [`PROGRESS_EVERY`] runs say how far
    /// the suite is and its pace so far, so a long run's log shows how it
    /// is going (and any slowing) before it ends.
    pub fn done_one(&self, name: &str, of: usize, began: Instant) {
        let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        if done.is_multiple_of(PROGRESS_EVERY) || done == of {
            let secs = began.elapsed().as_secs_f64();
            eprintln!(
                "{name}: {done} of {of} runs ended at {secs:.0}s ({:.1} runs/s so far)",
                done as f64 / secs
            );
        }
    }

    fn failed(&self, why: String) {
        self.failures.lock().unwrap().push(why);
    }
}

/// Run `gap` in order on `scene`: whole on `groups`, or cut off for good.
pub async fn run_gap(
    world: &World,
    gates: &Gates,
    scene: &Arc<Scene>,
    groups: &Arc<re_ofscp_server::groups::Groups>,
    gap: &[Elem],
    log: &mut Log,
    tally: &Tally,
) {
    for e in gap {
        let began = log.tick();
        let (how, answer) = match e.cut {
            None => (
                How::Whole,
                perform(groups.clone(), scene.clone(), e.op).await,
            ),
            Some(k) => match stall(&world.env, gates, scene, e.op, k).await {
                Reached::At(s) => (How::Cut(k), s.cut(gates).await),
                Reached::Ended(a, _) => {
                    tally.cut_past_end.fetch_add(1, Ordering::Relaxed);
                    (How::Whole, a)
                }
            },
        };
        log.ended(e.op, how, began, answer);
    }
}

/// One stall: `held` to its gate, `gap` in order, `held` let go; then the
/// judgement and I8.
pub async fn one_stall(world: &World, gates: &Gates, held: Gate, gap: &[Elem], tally: &Tally) {
    let gap_line = gap.iter().map(ToString::to_string).collect::<Vec<_>>();
    let head = format!("{held}; gap [{}]", gap_line.join(", "));
    let turn = world.turn(gap.iter().map(|e| e.op).chain([held.op])).await;
    let Some((scene, stalled)) = to_gate(world, gates, held, &head, tally).await else {
        return;
    };
    let groups = world.groups();
    let mut log = Log::default();
    let began = log.tick();
    let at = stalled.text.clone();
    run_gap(world, gates, &scene, &groups, gap, &mut log, tally).await;
    let answer = stalled.release(gates).await;
    log.ended(held.op, How::Held(held.gate), began, answer);
    groups.flush().await;
    tally.runs.fetch_add(1, Ordering::Relaxed);
    let judged = match judge(world, &scene, &log).await {
        Ok(_) => unstuck(world, &scene, turn).await,
        Err(why) => Err(why),
    };
    if let Err(why) = judged {
        tally.failed(format!("{head} (held at «{at}»): {} => {why}", log.line()));
    }
}

/// A fresh scene of `held`'s start, and `held` stopped at its gate there,
/// in the caller's turn ([`super::protocol::Turn`]). The gate was counted
/// on a run alone; another run's write can make a statement here stay
/// contended past its repeats and end the operation sooner (`409`), so a
/// gate not reached is tried twice more on fresh scenes, then reported as
/// a failure.
pub async fn to_gate(
    world: &World,
    gates: &Gates,
    held: Gate,
    head: &str,
    tally: &Tally,
) -> Option<(Arc<Scene>, super::stall::Stalled)> {
    let mut ended = Vec::new();
    for _ in 0..3 {
        let scene = Scene::new(world, held.start).await;
        match stall(&world.env, gates, &scene, held.op, held.gate).await {
            Reached::At(s) => return Some((scene, s)),
            Reached::Ended(a, n) => ended.push(format!("{a} after {n} queries")),
        }
    }
    tally.failed(format!("{head}: gate never reached: {}", ended.join("; ")));
    None
}

/// Run every one of `picked` (numbers into the product of `held` and
/// `seqs`, held gate major) as a one-stall run, many at once; `name` and
/// `began` are for the progress lines.
pub async fn one_stall_runs(
    world: &World,
    gates: &Gates,
    held: &[Gate],
    seqs: &[Vec<Elem>],
    picked: Vec<usize>,
    tally: &Tally,
    (name, began): (&str, Instant),
) {
    let of = picked.len();
    futures_util::stream::iter(picked)
        .for_each_concurrent(AT_ONCE, |i| async move {
            let (h, s) = (held[i / seqs.len()], &seqs[i % seqs.len()]);
            one_stall(world, gates, h, s, tally).await;
            tally.done_one(name, of, began);
        })
        .await;
}
