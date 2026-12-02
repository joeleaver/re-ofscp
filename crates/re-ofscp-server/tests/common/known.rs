//! An operation stepped statement by statement to one named by what it is
//! (a commit, a fence, a removal's write…), for the tests of known
//! failures by name (tests/protocol_known*.rs; design section 13, "Tests"
//! 4). Every query the operation sends is held in turn (`gated.rs`) and
//! let through until the one asked for comes; the operation then waits
//! before sending it. Released, it runs to its end; cut, that query and
//! every later one fail without reaching the database, as if its process
//! died there.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use re_ofscp_server::groups::Groups;
use tokio::task::JoinHandle;

use super::gated::{Gated, Held};
use super::groups::Env;
use super::lost::{Kind, is_write, kind};
use super::protocol::{Answer, Op, Scene, perform};

/// A text every query contains (a ping has none).
const EVERY: &str = "(";
/// How long an operation may take between two of its queries.
const QUIET: Duration = Duration::from_secs(20);

/// A query's text without its frame's control bytes.
pub fn flat(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

/// An operation waiting to send the query it was stepped to.
pub struct Stepped {
    gated: Gated,
    held: Option<Held>,
    task: JoinHandle<Answer>,
    /// What it is, for messages.
    name: String,
    /// The query it waits to send.
    pub text: String,
}

/// Start `run` over a provider of its own, every query held.
pub async fn begin<F, Fut>(env: &Env, name: &str, run: F) -> Stepped
where
    F: FnOnce(Arc<Groups>) -> Fut,
    Fut: Future<Output = Answer> + Send + 'static,
{
    let gated = Gated::new(env, EVERY).await;
    started(gated, name, run)
}

/// As [`begin`], its queries going on to the database at `upstream` (a
/// proxy that may lose them, `proxy.rs`).
pub async fn begin_through<F, Fut>(env: &Env, upstream: &str, name: &str, run: F) -> Stepped
where
    F: FnOnce(Arc<Groups>) -> Fut,
    Fut: Future<Output = Answer> + Send + 'static,
{
    let gated = Gated::through(env, upstream, EVERY).await;
    started(gated, name, run)
}

fn started<F, Fut>(gated: Gated, name: &str, run: F) -> Stepped
where
    F: FnOnce(Arc<Groups>) -> Fut,
    Fut: Future<Output = Answer> + Send + 'static,
{
    let task = tokio::spawn(run(gated.groups.clone()));
    Stepped {
        gated,
        held: None,
        task,
        name: name.to_owned(),
        text: String::new(),
    }
}

/// `op` of `scene`, begun.
pub async fn begin_op(env: &Env, scene: &Arc<Scene>, op: Op) -> Stepped {
    let scene = scene.clone();
    begin(env, &op.to_string(), move |g| perform(g, scene, op)).await
}

/// `op` of `scene`, stepped to the first query `at` names.
pub async fn op_at(env: &Env, scene: &Arc<Scene>, op: Op, what: &str, at: At) -> Stepped {
    let mut s = begin_op(env, scene, op).await;
    s.to(what, at).await;
    s
}

/// Which query to stop at, by its text.
pub type At = Box<dyn Fn(&str) -> bool + Send>;

impl Stepped {
    /// Let the waiting query and the next ones through, up to the first
    /// that `at` names (`what`), which then waits. Panics if the operation
    /// ends first: the interleaving asked for did not happen.
    pub async fn to(&mut self, what: &str, at: At) {
        loop {
            drop(self.held.take());
            tokio::select! {
                biased;
                ended = &mut self.task => {
                    let answer = ended.map_or_else(|e| format!("task: {e}"), |a| a.to_string());
                    panic!("{} ended ({answer}) before {what}", self.name);
                }
                held = self.gated.try_held(QUIET) => {
                    let held = held.unwrap_or_else(|| panic!("{} hung before {what}", self.name));
                    let text = flat(held.text());
                    self.held = Some(held);
                    if at(&text) {
                        self.text = text;
                        return;
                    }
                }
            }
        }
    }

    /// Let the waiting query reach the database and take effect, but lose
    /// its answer; the operation's next query then waits.
    pub async fn lose_answer(&mut self) {
        let held = self.held.take().expect("no query waits");
        held.lose_answer();
        let next = self.gated.try_held(QUIET).await;
        let next = next.unwrap_or_else(|| panic!("{} sent nothing after a lost answer", self.name));
        self.text = flat(next.text());
        self.held = Some(next);
    }

    /// Let it go: its answer, once its tasks are done.
    pub async fn release(self) -> Answer {
        let Self {
            gated, held, task, ..
        } = self;
        gated.hold(None);
        drop(held);
        let answer = finish(task).await;
        gated.groups.flush().await;
        answer
    }

    /// Cut it off here for good: its answer, once every query it still
    /// sends (its tasks' included) has failed.
    pub async fn cut(self) -> Answer {
        let Self {
            mut gated,
            held,
            mut task,
            ..
        } = self;
        if let Some(h) = held {
            h.cut();
        }
        let answer = loop {
            tokio::select! {
                biased;
                ended = &mut task => break ended.unwrap_or_else(|e| Answer::Bad(format!("task: {e}"))),
                held = gated.try_held(QUIET) => match held {
                    Some(h) => h.cut(),
                    None => {
                        task.abort();
                        break Answer::Bad(format!("a cut operation hung for {QUIET:?}"));
                    }
                }
            }
        };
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

/// A write of the kind `k`.
pub fn write_of(k: Kind) -> At {
    Box::new(move |t| is_write(t) && kind(t) == k)
}

/// T5: a transfer's commit.
pub fn commit() -> At {
    write_of(Kind::Commit)
}

/// W3: a fence.
pub fn fence() -> At {
    write_of(Kind::Fence)
}

/// D2: a delete's first write.
pub fn deleting() -> At {
    write_of(Kind::Deleting)
}

/// J4: a join's activation.
pub fn activation() -> At {
    write_of(Kind::Activate)
}

/// Any write.
pub fn any_write() -> At {
    Box::new(is_write)
}

/// The filter text naming `key` (`"{group} {actor}"`).
fn names(t: &str, key: &str) -> bool {
    t.contains(&format!(".key == \"{key}\""))
}

/// A read of the row `key`.
pub fn row_read(key: String) -> At {
    Box::new(move |t| names(t, &key) && !is_write(t))
}

/// A read of the group `gid`.
pub fn group_read(gid: String) -> At {
    Box::new(move |t| t.contains(&format!("Group.filter(.group_id == \"{gid}\"")) && !is_write(t))
}

/// W4 of a removal: the row `key` made `leaving`.
pub fn removal_of(key: String) -> At {
    Box::new(move |t| names(t, &key) && t.contains(", status: \"leaving\"") && is_write(t))
}

/// T3d: the row `key` written whole for its owner handing the group on.
pub fn former_owner_write(key: String) -> At {
    Box::new(move |t| {
        names(t, &key) && t.contains(".update(") && t.contains(", status: \"active\", role: ")
    })
}

/// S: a stamp of the row `key` (guarded on its role, not a version).
pub fn stamp_of(key: String) -> At {
    Box::new(move |t| names(t, &key) && t.contains(" && .role == ") && t.contains(".update("))
}
