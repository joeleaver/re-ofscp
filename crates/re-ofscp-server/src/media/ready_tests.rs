//! The readiness state machine on its own, with runs the tests hold,
//! cancel or panic, and a paused clock for the request's wait.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

use tokio::sync::oneshot;

use super::*;

fn phase(r: &Readiness) -> Phase {
    *r.phase.borrow()
}

/// Wait until a caller has taken the run.
async fn until_running(r: &Readiness) {
    let mut changes = r.phase.subscribe();
    changes
        .wait_for(|p| matches!(p, Phase::Running { .. }))
        .await
        .unwrap();
}

/// A run that never ends, taken by a background caller in its own task.
fn held_forever(r: &Arc<Readiness>, at: i64) -> tokio::task::JoinHandle<Result<(), DbError>> {
    let r = r.clone();
    tokio::spawn(async move {
        r.wait(
            Caller::Background,
            move || at,
            std::future::pending::<Result<(), DbError>>,
        )
        .await
    })
}

/// A run that succeeds, counting itself in `runs`.
async fn counted(runs: &AtomicUsize) -> Result<(), DbError> {
    runs.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

async fn fails() -> Result<(), DbError> {
    Err(DbError::Unavailable("database down".to_owned()))
}

async fn panics() -> Result<(), DbError> {
    panic!("a bug in the backfill")
}

#[test]
fn the_backoff_doubles_up_to_its_cap() {
    assert_eq!(backoff_secs(1), 60);
    assert_eq!(backoff_secs(2), 120);
    assert_eq!(backoff_secs(4), 480);
    assert_eq!(backoff_secs(5), RETRY_MAX_SECS);
    assert_eq!(backoff_secs(u32::MAX), RETRY_MAX_SECS);
}

#[tokio::test]
async fn a_cancelled_first_run_is_not_counted_and_any_caller_runs_it_again() {
    let r = Arc::new(Readiness::default());
    let held = held_forever(&r, 0);
    until_running(&r).await;
    held.abort();
    assert!(held.await.unwrap_err().is_cancelled());
    let fresh = Phase::Pending {
        failures: 0,
        retry_at: i64::MIN,
    };
    assert_eq!(phase(&r), fresh);

    // No run has failed, so even a request may start it, at once.
    let runs = AtomicUsize::new(0);
    r.wait(Caller::Request, || 0, || counted(&runs))
        .await
        .unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(phase(&r), Phase::Done);
}

#[tokio::test]
async fn a_cancelled_retry_keeps_its_failures_and_only_the_background_retries() {
    let r = Arc::new(Readiness::default());
    let failed = r.wait(Caller::Background, || 0, fails).await;
    assert!(matches!(failed, Err(DbError::Unavailable(_))), "{failed:?}");
    let backing_off = Phase::Pending {
        failures: 1,
        retry_at: RETRY_FIRST_SECS,
    };
    assert_eq!(phase(&r), backing_off);

    let held = held_forever(&r, RETRY_FIRST_SECS);
    until_running(&r).await;
    held.abort();
    assert!(held.await.unwrap_err().is_cancelled());
    let retry_now = Phase::Pending {
        failures: 1,
        retry_at: i64::MIN,
    };
    assert_eq!(phase(&r), retry_now);

    // A request still never runs it after a failure...
    let runs = AtomicUsize::new(0);
    let refused = r.wait(Caller::Request, || 0, || counted(&runs)).await;
    assert!(
        matches!(refused, Err(DbError::Unavailable(_))),
        "{refused:?}"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 0);
    // ...but the background runs it at once, without a new backoff.
    r.wait(Caller::Background, || 0, || counted(&runs))
        .await
        .unwrap();
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(phase(&r), Phase::Done);
}

#[tokio::test]
async fn the_backoff_counts_from_when_the_failed_run_ended() {
    let r = Readiness::default();
    let clock = AtomicI64::new(0);
    let failed = r
        .wait(
            Caller::Background,
            || clock.load(Ordering::SeqCst),
            || async {
                // The run takes ten minutes of the provider's clock.
                clock.store(600, Ordering::SeqCst);
                fails().await
            },
        )
        .await;
    assert!(failed.is_err());
    let backing_off = Phase::Pending {
        failures: 1,
        retry_at: 600 + RETRY_FIRST_SECS,
    };
    assert_eq!(phase(&r), backing_off);
}

#[test]
fn a_run_that_panics_when_called_is_not_counted() {
    let r = Readiness::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let call = std::panic::AssertUnwindSafe(|| {
        rt.block_on(r.wait(
            Caller::Background,
            || 0,
            || -> std::future::Ready<Result<(), DbError>> {
                panic!("a bug before the backfill's future exists")
            },
        ))
    });
    assert!(std::panic::catch_unwind(call).is_err());
    let fresh = Phase::Pending {
        failures: 0,
        retry_at: i64::MIN,
    };
    assert_eq!(phase(&r), fresh);
}

#[tokio::test]
async fn a_panicking_run_is_not_counted() {
    let r = Arc::new(Readiness::default());
    let task = {
        let r = r.clone();
        tokio::spawn(async move { r.wait(Caller::Background, || 0, panics).await })
    };
    assert!(task.await.unwrap_err().is_panic());
    let fresh = Phase::Pending {
        failures: 0,
        retry_at: i64::MIN,
    };
    assert_eq!(phase(&r), fresh);
}

#[tokio::test(start_paused = true)]
async fn a_request_waits_for_a_run_in_progress_at_most_ready_wait() {
    let r = Arc::new(Readiness::default());
    let (release, released) = oneshot::channel::<()>();
    let background = {
        let r = r.clone();
        tokio::spawn(async move {
            r.wait(
                Caller::Background,
                || 0,
                || async move {
                    released.await.ok();
                    Ok(())
                },
            )
            .await
        })
    };
    until_running(&r).await;

    // Past the wait: refused, without running it a second time.
    let runs = AtomicUsize::new(0);
    let started = tokio::time::Instant::now();
    // Bounded, so a request that waited forever fails here, not hangs.
    let refused = tokio::time::timeout(
        READY_WAIT * 2,
        r.wait(Caller::Request, || 0, || counted(&runs)),
    )
    .await
    .expect("a request waits at most READY_WAIT");
    assert!(
        matches!(refused, Err(DbError::Unavailable(_))),
        "{refused:?}"
    );
    assert_eq!(started.elapsed(), READY_WAIT);
    assert_eq!(runs.load(Ordering::SeqCst), 0);

    // Within the wait: the request sees the run finish.
    let request = {
        let r = r.clone();
        tokio::spawn(async move {
            r.wait(
                Caller::Request,
                || 0,
                || async { Err(DbError::Unavailable("not to be run".to_owned())) },
            )
            .await
        })
    };
    tokio::time::sleep(READY_WAIT / 2).await;
    release.send(()).unwrap();
    request.await.unwrap().unwrap();
    background.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_background_waits_for_a_run_in_progress_however_long() {
    let r = Arc::new(Readiness::default());
    let (release, released) = oneshot::channel::<()>();
    let first = {
        let r = r.clone();
        tokio::spawn(async move {
            r.wait(
                Caller::Background,
                || 0,
                || async move {
                    released.await.ok();
                    Ok(())
                },
            )
            .await
        })
    };
    until_running(&r).await;
    let second = {
        let r = r.clone();
        tokio::spawn(async move {
            r.wait(
                Caller::Background,
                || 0,
                || async { Err(DbError::Unavailable("not to be run".to_owned())) },
            )
            .await
        })
    };
    tokio::time::sleep(READY_WAIT * 100).await;
    assert!(!second.is_finished());
    release.send(()).unwrap();
    second.await.unwrap().unwrap();
    first.await.unwrap().unwrap();
}
