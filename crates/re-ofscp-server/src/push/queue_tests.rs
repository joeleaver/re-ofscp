//! Unit tests for the push queue.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ofscp_core::Actor;
use tokio::sync::Semaphore;

use super::*;
use crate::notifications::store::kind;
use crate::push::{CALL_ENDED_KIND, CALL_KIND};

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

/// A push of `kind` about the call `call`, to `user`.
fn call_job(user: &str, kind: &'static str, call: usize) -> Job {
    Job {
        owner: Actor::parse_canonical(&format!("{user}@a.example")).unwrap(),
        kind,
        channel_id: "dm_1".to_owned(),
        group_id: String::new(),
        message_id: format!("call_{call}"),
    }
}

#[tokio::test]
async fn a_ring_ended_push_gives_way_to_no_other_kind() {
    let (q, log) = recording(limits(1, 3, 64));
    let hold = q.hold();
    q.offer(call_job("alice", CALL_ENDED_KIND, 0));
    // A burst behind it: each new push takes the place of the oldest that
    // is not a ring-ended push.
    for i in 1..6 {
        q.offer(call_job("alice", CALL_KIND, i));
    }
    assert_eq!((q.unfinished(), q.dropped()), (3, 3));
    // Full of ring-ended pushes, the line drops a new push of another
    // kind, and a new ring-ended push takes the oldest one's place.
    for i in 6..8 {
        q.offer(call_job("alice", CALL_ENDED_KIND, i));
    }
    q.offer(call_job("alice", CALL_KIND, 8));
    q.offer(call_job("alice", CALL_ENDED_KIND, 9));
    assert_eq!((q.unfinished(), q.dropped()), (3, 7));
    drop(hold);
    finish(&q).await;
    assert_eq!(
        *log.lock().unwrap(),
        ["alice/call_6", "alice/call_7", "alice/call_9"]
    );
}

#[tokio::test]
async fn a_ring_push_that_gives_way_takes_its_ring_ended_push() {
    let (q, log) = recording(limits(1, 3, 64));
    let hold = q.hold();
    q.offer(call_job("alice", CALL_KIND, 0));
    q.offer(call_job("alice", CALL_KIND, 1));
    q.offer(call_job("alice", CALL_ENDED_KIND, 0));
    // Ring 0's push gives way, and its ring-ended push goes with it.
    q.offer(call_job("alice", CALL_KIND, 2));
    assert_eq!((q.unfinished(), q.dropped()), (2, 2));
    assert_eq!(q.shared.lock().queued, 2);
    drop(hold);
    finish(&q).await;
    assert_eq!(*log.lock().unwrap(), ["alice/call_1", "alice/call_2"]);
}

#[tokio::test(start_paused = true)]
async fn a_push_offered_later_is_queued_then_and_waited_for() {
    let (q, log) = recording(limits(1, 8, 64));
    let at = tokio::time::Instant::now() + Duration::from_secs(5);
    q.later(job("alice", 0), at);
    assert_eq!(q.unfinished(), 1);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(log.lock().unwrap().is_empty());
    finish(&q).await;
    assert!(tokio::time::Instant::now() >= at);
    assert_eq!(*log.lock().unwrap(), ["alice/msg_0"]);
}

#[tokio::test(start_paused = true)]
async fn at_shutdown_put_off_pushes_are_dropped_not_waited_for() {
    let (q, log) = recording(limits(1, 8, 64));
    let start = tokio::time::Instant::now();
    let at = start + Duration::from_secs(3600);
    q.later(job("alice", 0), at);
    q.later(job("bob", 1), at);
    q.offer(job("carol", 2));
    q.stop_delaying();
    // Only carol's push is waited for: `finish` would time out first.
    finish(&q).await;
    assert!(tokio::time::Instant::now() < at);
    // Nor is one put off afterwards.
    q.later(job("alice", 3), start);
    assert_eq!(q.unfinished(), 0);
    tokio::time::sleep_until(at + Duration::from_secs(1)).await;
    assert_eq!(*log.lock().unwrap(), ["carol/msg_2"]);
    assert_eq!(q.dropped(), 0);
}

#[tokio::test(start_paused = true)]
async fn put_off_pushes_count_toward_the_total() {
    let (q, log) = recording(limits(1, 8, 2));
    let hold = q.hold();
    let at = tokio::time::Instant::now() + Duration::from_secs(3);
    q.offer(job("alice", 0));
    q.later(job("bob", 1), at);
    // Full: neither a push put off nor one offered finds room.
    q.later(job("carol", 2), at);
    q.offer(job("dave", 3));
    assert_eq!((q.unfinished(), q.dropped()), (2, 2));
    drop(hold);
    finish(&q).await;
    assert_eq!(*log.lock().unwrap(), ["alice/msg_0", "bob/msg_1"]);
}

#[tokio::test(start_paused = true)]
async fn a_user_s_put_off_pushes_are_bounded_and_queued_in_order() {
    let (q, log) = recording(limits(1, 3, 64));
    let at = tokio::time::Instant::now() + Duration::from_secs(3);
    // More than the user's bound, all due at once: the oldest gives way,
    // and the rest join the line in the order they were put off.
    for i in 0..4 {
        q.later(job("alice", i), at);
    }
    assert_eq!((q.unfinished(), q.dropped()), (3, 1));
    // One due sooner, though put off later, is queued sooner.
    let (r, early) = recording(limits(1, 3, 64));
    r.later(job("bob", 0), at);
    r.later(job("bob", 1), at - Duration::from_secs(2));
    finish(&q).await;
    finish(&r).await;
    assert_eq!(
        *log.lock().unwrap(),
        ["alice/msg_1", "alice/msg_2", "alice/msg_3"]
    );
    assert_eq!(*early.lock().unwrap(), ["bob/msg_1", "bob/msg_0"]);
    // Each user's timer stopped with their last push.
    assert!(q.shared.lock().delayed.is_empty());
}
