//! One stall (design section 13, "Tests" 1): each operation of the table
//! (`common/protocol.rs`) is held at each of its statements, every query
//! it sends being a gate (`common/stall.rs`); in the gap an ordered
//! sequence of others runs, each to its end or one of them cut off at a
//! gate for good; then it is let go. Every run is judged on the stored
//! state and the answers (I1 to I10 as far as they show), and then a fresh
//! transfer and a fresh removal must succeed (I8).
//!
//! The tables are large: 420 gates by 163 sequences of one (68,460 runs)
//! and by 5,833 sequences of two (about 2.4 million). CI runs fixed
//! samples, drawn by splitmix64 from [`SEED`] (xor the length), the same
//! on every run of the suite:
//! - [`one_stall_one_in_the_gap`]: [`ONE_SAMPLE`] runs of sequences of one
//!   (each operation whole, or cut off at one of its first eight queries);
//! - [`one_stall_two_in_the_gap`]: [`TWO_SAMPLE`] runs of sequences of two.
//!
//! By name only (`cargo test --test protocol_one_stall -- --ignored
//! <name>`): [`one_stall_one_in_the_gap_exhaustive`], every run of the
//! table of one; [`one_stall_two_in_the_gap_wide_sample`] and
//! [`one_stall_three_in_the_gap_sample`], [`TWO_WIDE_SAMPLE`] and
//! [`THREE_SAMPLE`] runs of the tables of two and of three.

mod common;

use std::time::Instant;

use common::protocol::{CATALOGUE, Start, World, holdable};
use common::protocol_table::{CUT_GATES, Tally, gates_of, one_stall_runs, sample, sequences};
use common::stall::Gates;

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

/// Hold every operation of the table at every gate from every start, with
/// `len` in the gap; `budget` runs of the product at most, sampled.
async fn table(name: &str, len: usize, budget: Option<usize>) {
    let began = Instant::now();
    let world = World::new().await;
    let gates = Gates::default();
    let held = gates_of(&world, &gates, &Start::ALL, &holdable()).await;
    let seqs = sequences(&CATALOGUE, len, CUT_GATES);
    let total = held.len() * seqs.len();
    let picked = match budget {
        Some(n) => sample(total, n, SEED ^ len as u64),
        None => (0..total).collect(),
    };
    eprintln!(
        "{name}: {} gates x {} sequences = {total} runs; running {}",
        held.len(),
        seqs.len(),
        picked.len()
    );
    let tally = Tally::default();
    one_stall_runs(&world, &gates, &held, &seqs, picked, &tally).await;
    tally.report(name, began);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_stall_one_in_the_gap() {
    table("one stall, one in the gap", 1, Some(ONE_SAMPLE)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn one_stall_one_in_the_gap_exhaustive() {
    table("one stall, one in the gap (every run)", 1, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_stall_two_in_the_gap() {
    table("one stall, two in the gap", 2, Some(TWO_SAMPLE)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn one_stall_two_in_the_gap_wide_sample() {
    table("one stall, two in the gap (wide)", 2, Some(TWO_WIDE_SAMPLE)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "long: run by name"]
async fn one_stall_three_in_the_gap_sample() {
    table("one stall, three in the gap", 3, Some(THREE_SAMPLE)).await;
}
