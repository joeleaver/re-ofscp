//! Unit tests for the push queue.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ofscp_core::Actor;
use tokio::sync::Semaphore;

use super::*;
use crate::notifications::store::kind;

fn job(user: &str, message: usize) -> Job {
    Job {
        owner: Actor::parse_canonical(&format!("{user}@a.example")).unwrap(),
        kind: kind::MENTION,
        channel_id: "chn_1".to_owned(),
        group_id: "grp_1".to_owned(),
        message_id: format!("msg_{message}"),
    }
}

type Log = Arc<Mutex<Vec<String>>>;

/// A queue whose turns record `user/message`.
fn recording(limits: Limits) -> (Queue, Log) {
    let log = Log::default();
    let into = log.clone();
    let run: Run = Arc::new(move |j: Job| {
        let into = into.clone();
        Box::pin(async move {
            let line = format!("{}/{}", j.owner.handle(), j.message_id);
            into.lock().unwrap().push(line);
        })
    });
    (Queue::new(run, limits), log)
}

fn limits(slots: usize, per_user: usize, total: usize) -> Limits {
    Limits {
        slots,
        per_user,
        total,
    }
}

async fn finish(q: &Queue) {
    tokio::time::timeout(Duration::from_secs(5), q.flush())
        .await
        .unwrap();
    assert_eq!(q.unfinished(), 0);
}

#[tokio::test]
async fn users_take_turns() {
    let (q, log) = recording(limits(1, 8, 64));
    let hold = q.hold();
    for i in 0..3 {
        q.offer(job("alice", i));
    }
    q.offer(job("bob", 9));
    assert_eq!(q.unfinished(), 4);
    drop(hold);
    finish(&q).await;
    assert_eq!(
        *log.lock().unwrap(),
        ["alice/msg_0", "bob/msg_9", "alice/msg_1", "alice/msg_2"]
    );
    assert!(q.shared.lock().lines.is_empty());
}

#[tokio::test]
async fn a_users_oldest_gives_way_and_others_keep_theirs() {
    let (q, log) = recording(limits(1, 2, 64));
    let hold = q.hold();
    q.offer(job("bob", 0));
    for i in 0..5 {
        q.offer(job("alice", i));
    }
    assert_eq!((q.unfinished(), q.dropped()), (3, 3));
    drop(hold);
    finish(&q).await;
    assert_eq!(
        *log.lock().unwrap(),
        ["bob/msg_0", "alice/msg_3", "alice/msg_4"]
    );
}

#[tokio::test]
async fn past_the_total_new_pushes_are_dropped() {
    let (q, log) = recording(limits(1, 2, 3));
    let hold = q.hold();
    for (user, i) in [("alice", 0), ("alice", 1), ("bob", 2), ("carol", 3)] {
        q.offer(job(user, i));
    }
    assert_eq!((q.unfinished(), q.dropped()), (3, 1));
    // A push that replaces its user's oldest needs no room.
    q.offer(job("alice", 4));
    assert_eq!((q.unfinished(), q.dropped()), (3, 2));
    drop(hold);
    finish(&q).await;
    assert_eq!(
        *log.lock().unwrap(),
        ["alice/msg_1", "bob/msg_2", "alice/msg_4"]
    );
}

#[tokio::test]
async fn slots_bound_the_turns_and_a_user_has_one_at_a_time() {
    let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let gate = Arc::new(Semaphore::new(0));
    let (n, m, g) = (now.clone(), most.clone(), gate.clone());
    let run: Run = Arc::new(move |_| {
        let (n, m, g) = (n.clone(), m.clone(), g.clone());
        Box::pin(async move {
            m.fetch_max(n.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            g.acquire().await.unwrap().forget();
            n.fetch_sub(1, Ordering::SeqCst);
        })
    });
    let q = Queue::new(run, limits(2, 8, 64));
    for i in 0..3 {
        q.offer(job("alice", i));
    }
    settle(|| now.load(Ordering::SeqCst) == 1).await;
    for user in ["bob", "carol"] {
        q.offer(job(user, 0));
    }
    settle(|| now.load(Ordering::SeqCst) == 2).await;
    // Two slots, and alice's other pushes wait for her turn to end.
    assert_eq!(q.shared.lock().queued, 3);
    gate.add_permits(5);
    finish(&q).await;
    assert_eq!(most.load(Ordering::SeqCst), 2);
}

async fn settle(done: impl Fn() -> bool) {
    for _ in 0..200 {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("did not settle");
}

#[tokio::test]
async fn a_panicking_turn_is_finished_and_the_rest_go_on() {
    let ran = Arc::new(AtomicUsize::new(0));
    let count = ran.clone();
    let run: Run = Arc::new(move |j: Job| {
        let count = count.clone();
        Box::pin(async move {
            count.fetch_add(1, Ordering::SeqCst);
            assert_ne!(j.message_id, "msg_0", "this turn panics");
        })
    });
    let q = Queue::new(run, limits(1, 8, 64));
    q.offer(job("alice", 0));
    q.offer(job("alice", 1));
    q.offer(job("bob", 2));
    finish(&q).await;
    assert_eq!(ran.load(Ordering::SeqCst), 3);
    settle(|| q.shared.lock().drainers == 0).await;
}

#[tokio::test]
async fn offering_outside_a_turn_never_waits() {
    let run: Run = Arc::new(|_| Box::pin(std::future::pending()));
    let q = Queue::new(run, limits(1, 4, 16));
    // Synchronous: however stuck the turns are, this returns.
    for i in 0..1000 {
        q.offer(job("alice", i));
    }
    assert!(q.unfinished() <= 5);
    assert!(q.dropped() >= 995);
}
