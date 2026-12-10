//! One stall (design section 13, "Tests" 1): each operation of the table
//! (`common/protocol.rs`) is held at each of its statements, every query
//! it sends being a gate (`common/stall.rs`); in the gap an ordered
//! sequence of others runs, each to its end or one of them cut off at a
//! gate for good; then it is let go. Every run is judged on the stored
//! state and the answers (I1 to I10 as far as they show), and then a fresh
//! transfer and a fresh removal must succeed (I8).
//!
//! The tables are large: 436 gates by 163 sequences of one (71,068 runs)
//! and by 5,833 sequences of two (about 2.5 million). CI runs fixed
//! samples, drawn by splitmix64 from [`SEED`] (xor the length), the same
//! on every run of the suite:
//! - [`one_stall_one_in_the_gap`]: [`ONE_SAMPLE`] runs of sequences of one
//!   (each operation whole, or cut off at one of its first eight queries);
//! - [`one_stall_two_in_the_gap`]: [`TWO_SAMPLE`] runs of sequences of two.
//!
//! By name only, nightly (.github/workflows/nightly.yml) or by hand
//! (`cargo test --test protocol_one_stall -- --ignored --exact <name>`):
//! [`one_stall_one_in_the_gap_exhaustive`], every run of the
//! table of one; [`one_stall_two_in_the_gap_wide_sample`] and
//! [`one_stall_three_in_the_gap_sample`], [`TWO_WIDE_SAMPLE`] and
//! [`THREE_SAMPLE`] runs of the tables of two and of three. Each of these
//! runs one shard of its runs when `PROTOCOL_SHARD` is `<index>/<count>`
//! ([`Shard`]), so the nightly can split each table over several jobs.
//!
//! [`a_sweep_waits_for_the_runs_in_flight`] checks the harness itself: a
//! run's sweep never strikes another run's operation in flight.

mod common;

use std::time::{Duration, Instant};

use common::protocol::{Answer, CATALOGUE, Op, Scene, Start, Who, World, holdable, perform};
use common::protocol_table::{
    CUT_GATES, Shard, Tally, expect_size, gates_of, one_stall_runs, sample, sequences,
};
use common::stall::{Gates, Reached, count, stall};

/// The seed of every sample of this suite.
const SEED: u64 = 0x0f5c_0001;
/// Runs of the CI sample of sequences of one.
const ONE_SAMPLE: usize = 6_000;
/// Runs of the CI sample of sequences of two.
const TWO_SAMPLE: usize = 4_000;
/// Runs of the wider sample of sequences of two (by name).
const TWO_WIDE_SAMPLE: usize = 100_000;
/// Runs of the sample of sequences of three (by name).
const THREE_SAMPLE: usize = 100_000;
/// The tables' sizes, of one, two and three in the gap: 436 held gates by
/// 163, 5,833 and 162,811 sequences (as of 2026-12-10).
const TOTALS: [usize; 3] = [71_068, 2_543_188, 70_985_596];

/// Hold every operation of the table at every gate from every start, with
/// `len` in the gap; `budget` runs of the product at most, sampled; of
/// those, `shard`'s.
async fn table(name: &str, len: usize, budget: Option<usize>, shard: Shard) {
    let began = Instant::now();
    let world = World::new().await;
    let gates = Gates::default();
    let held = gates_of(&world, &gates, &Start::ALL, &holdable()).await;
    let seqs = sequences(&CATALOGUE, len, CUT_GATES);
    let total = held.len() * seqs.len();
    expect_size(name, total, TOTALS[len - 1]);
    let picked = match budget {
        Some(n) => sample(total, n, SEED ^ len as u64),
        None => (0..total).collect(),
    };
    let of = picked.len();
    let picked = shard.take(picked);
    eprintln!(
        "{name}: {} gates x {} sequences = {total} runs; {of} picked, running {} ({shard})",
        held.len(),
        seqs.len(),
        picked.len()
    );
    let tally = Tally::default();
    one_stall_runs(&world, &gates, &held, &seqs, picked, &tally, (name, began)).await;
    tally.report(name, began);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_stall_one_in_the_gap() {
    table(
        "one stall, one in the gap",
        1,
        Some(ONE_SAMPLE),
        Shard::WHOLE,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn one_stall_one_in_the_gap_exhaustive() {
    let name = "one stall, one in the gap (every run)";
    table(name, 1, None, Shard::from_env()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_stall_two_in_the_gap() {
    table(
        "one stall, two in the gap",
        2,
        Some(TWO_SAMPLE),
        Shard::WHOLE,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn one_stall_two_in_the_gap_wide_sample() {
    let name = "one stall, two in the gap (wide)";
    table(name, 2, Some(TWO_WIDE_SAMPLE), Shard::from_env()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn one_stall_three_in_the_gap_sample() {
    let name = "one stall, three in the gap";
    table(name, 3, Some(THREE_SAMPLE), Shard::from_env()).await;
}

/// The shards of a count partition a table's picked runs: every run is in
/// exactly one shard, and the shards differ in size by one at most. This
/// is what lets the nightly split a table over jobs with no loss.
#[test]
fn the_shards_partition_the_runs() {
    let tables = [
        (0..71_068).collect::<Vec<_>>(),
        sample(2_543_188, 100_000, SEED ^ 2),
        sample(70_985_596, 1_000, SEED ^ 3),
        vec![],
    ];
    for picked in tables {
        for count in 1..=13 {
            let shards: Vec<Vec<usize>> = (1..=count)
                .map(|index| Shard { index, count }.take(picked.clone()))
                .collect();
            let sizes: Vec<usize> = shards.iter().map(Vec::len).collect();
            let (lo, hi) = (sizes.iter().min(), sizes.iter().max());
            assert!(hi.unwrap() - lo.unwrap() <= 1, "{count} shards: {sizes:?}");
            let mut all: Vec<usize> = shards.into_iter().flatten().collect();
            all.sort_unstable();
            // `picked` is sorted and distinct, so equality is a partition.
            assert_eq!(all, picked, "{count} shards");
        }
    }
    assert_eq!(Shard::parse("3/8"), Some(Shard { index: 3, count: 8 }));
    assert_eq!(Shard::parse(" 1 / 1 "), Some(Shard::WHOLE));
    for bad in ["0/8", "9/8", "1/0", "8", "a/b", "", "1/8/2"] {
        assert_eq!(Shard::parse(bad), None, "{bad:?}");
    }
}

/// The runs share one database, and the sweeper's statements are
/// database-wide, a day on: beside another run it would expire that run's
/// pending rows mid-operation, and a join struck so answers `409`, legal
/// but less than the run claims to show. So a run's sweep waits for every
/// run in flight ([`common::protocol::Turn`]). Here C's join of a fresh
/// group is held with its pending row written; another run's sweep must
/// not end until the join has, which must then succeed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_waits_for_the_runs_in_flight() {
    let world = World::new().await;
    let gates = Gates::default();
    let store = &world.env.state.groups.store;
    let join = Op::J(Who::C);
    let queries = {
        let _turn = world.turn([join]).await;
        let scene = Scene::new(&world, Start::Fresh).await;
        count(&world.env, &gates, &scene, join).await.0
    };
    for gate in 1..=queries {
        let turn = world.turn([join]).await;
        let scene = Scene::new(&world, Start::Fresh).await;
        let Reached::At(held) = stall(&world.env, &gates, &scene, join, gate).await else {
            panic!("J(C) ended before its query {gate} of {queries}");
        };
        let row = store.member_row(&scene.gid, scene.actor(Who::C)).await;
        if !row.unwrap().is_some_and(|r| r.status == "pending") {
            assert_eq!(held.release(&gates).await, Answer::Ok);
            continue;
        }
        // Another run's: the sweeper reads no scene.
        let sweep = async {
            let _turn = world.turn([Op::Sweep]).await;
            perform(world.groups(), scene.clone(), Op::Sweep).await
        };
        let mut sweep = std::pin::pin!(sweep);
        let early = tokio::time::timeout(Duration::from_secs(1), &mut sweep).await;
        let joined = held.release(&gates).await;
        drop(turn);
        let ran_early = early.is_ok();
        let swept = match early {
            Ok(a) => a,
            Err(_) => sweep.await,
        };
        let row = store.member_row(&scene.gid, scene.actor(Who::C)).await;
        let row = row.unwrap();
        assert!(
            !ran_early,
            "a sweep ran while J(C) was held at query {gate}; J(C)={joined}, row {row:?}"
        );
        assert_eq!((joined, swept), (Answer::Ok, Answer::Ok));
        assert!(row.is_some_and(|r| r.active), "C joined and is out");
        return;
    }
    panic!("J(C) wrote no pending row before any of its {queries} queries");
}
