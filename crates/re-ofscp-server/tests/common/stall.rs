//! An operation stopped between two of its statements (`gated.rs`): every
//! query it sends is a gate, so a gate is a number, the `k`-th query, and no
//! statement can be missed by a table of needles. Held at gate `k`, it has
//! sent queries 1 to `k - 1` and query `k` waits. Let go, it runs to its
//! end; cut off, query `k` and every later one fail without reaching the
//! database, for good, as if its process died there.
//!
//! A gate the operation ends before is reported ([`Reached::Ended`]), never
//! passed over.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::task::JoinHandle;

use super::gated::{Gated, Held};
use super::groups::Env;
use super::protocol::{Answer, Op, Scene, legible, perform};

/// A text every query contains (and a ping, which has none, does not).
const EVERY: &str = "(";
/// How long an operation may take between two of its queries.
const QUIET: Duration = Duration::from_secs(20);

/// Proxies to reuse, each with no query held and nothing to hold.
#[derive(Default)]
pub struct Gates(Mutex<Vec<Gated>>);

impl Gates {
    /// A proxy holding every query from now on.
    async fn take(&self, env: &Env) -> Gated {
        let reused = self.0.lock().unwrap().pop();
        let gated = match reused {
            Some(g) => g,
            None => Gated::new(env, EVERY).await,
        };
        gated.hold(Some(EVERY));
        gated
    }

    /// Back to the pool, once its operation has ended and its tasks are
    /// flushed.
    async fn give(&self, mut gated: Gated) {
        gated.hold(None);
        while gated.try_held(Duration::ZERO).await.is_some() {}
        self.0.lock().unwrap().push(gated);
    }
}

/// An operation held at a gate.
pub struct Stalled {
    gated: Gated,
    held: Held,
    task: JoinHandle<Answer>,
    /// The query it waits to send.
    pub text: String,
}

/// Where an operation sent to a gate stopped.
pub enum Reached {
    At(Stalled),
    /// It ended (with this answer) after `usize` queries, before the gate.
    Ended(Answer, usize),
}

/// Start `op` of `scene` and hold it at gate `gate` (1-based).
pub async fn stall(env: &Env, gates: &Gates, scene: &Arc<Scene>, op: Op, gate: usize) -> Reached {
    let mut gated = gates.take(env).await;
    let mut task = tokio::spawn(perform(gated.groups.clone(), scene.clone(), op));
    let mut sent = 0;
    loop {
        tokio::select! {
            biased;
            ended = &mut task => {
                let answer = ended.unwrap_or_else(|e| Answer::Bad(format!("task: {e}")));
                gated.hold(None);
                while gated.try_held(Duration::ZERO).await.is_some() {}
                gated.groups.flush().await;
                gates.give(gated).await;
                return Reached::Ended(answer, sent);
            }
            held = gated.try_held(QUIET) => {
                let Some(held) = held else {
                    task.abort();
                    let hung = Answer::Bad(format!("no query and no answer within {QUIET:?}"));
                    return Reached::Ended(hung, sent);
                };
                sent += 1;
                if sent == gate {
                    let text = legible(held.text());
                    return Reached::At(Stalled { gated, held, task, text });
                }
                drop(held);
            }
        }
    }
}

impl Stalled {
    /// Let it go and wait for its answer and its tasks.
    pub async fn release(self, gates: &Gates) -> Answer {
        let Self {
            gated, held, task, ..
        } = self;
        gated.hold(None);
        drop(held);
        let answer = finish(task).await;
        gated.groups.flush().await;
        gates.give(gated).await;
        answer
    }

    /// Cut it off here for good: its answer, once every query it still
    /// sends has failed.
    pub async fn cut(self, gates: &Gates) -> Answer {
        let Self {
            mut gated,
            held,
            mut task,
            ..
        } = self;
        held.cut();
        let answer = loop {
            tokio::select! {
                biased;
                ended = &mut task => {
                    break ended.unwrap_or_else(|e| Answer::Bad(format!("task: {e}")));
                }
                held = gated.try_held(QUIET) => match held {
                    Some(h) => h.cut(),
                    None => {
                        task.abort();
                        break Answer::Bad(format!("a cut operation hung for {QUIET:?}"));
                    }
                }
            }
        };
        // Its tasks may still send (an announcement's re-read): cut too.
        let flush = gated.groups.clone();
        let mut flushed = tokio::spawn(async move { flush.flush().await });
        loop {
            tokio::select! {
                biased;
                _ = &mut flushed => break,
                held = gated.try_held(QUIET) => match held {
                    Some(h) => h.cut(),
                    None => break,
                }
            }
        }
        gates.give(gated).await;
        answer
    }
}

async fn finish(task: JoinHandle<Answer>) -> Answer {
    match tokio::time::timeout(QUIET * 2, task).await {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => Answer::Bad(format!("task: {e}")),
        Err(_) => Answer::Bad("no answer after its release".to_owned()),
    }
}

/// How many queries `op` of `scene` sends running alone, and its answer:
/// its gates are 1 to that number.
pub async fn count(env: &Env, gates: &Gates, scene: &Arc<Scene>, op: Op) -> (usize, Answer) {
    match stall(env, gates, scene, op, usize::MAX).await {
        Reached::Ended(a, n) => (n, a),
        Reached::At(_) => unreachable!("no operation sends usize::MAX queries"),
    }
}
