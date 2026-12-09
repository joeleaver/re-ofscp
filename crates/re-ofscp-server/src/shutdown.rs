//! A graceful shutdown in bounded time: what each step may take, counted
//! from the signal, so that a step that runs late takes from its own share
//! and the whole ends within [`WITHIN`].
//!
//! jkbase gives a server no notice at all: it stops one by killing its VM
//! (`VmInstance::stop` and `hibernate`), with no signal to the processes in
//! it, so there is no timeout there to fit in and nothing may depend on
//! this running. [`WITHIN`] is what other supervisors commonly allow between
//! SIGTERM and SIGKILL (Docker's default, 10 s), with a margin.

use std::future::Future;
use std::io;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

/// When the HTTP server has ended: its WebSockets closed
/// ([`crate::ws::WsConfig::shutdown_grace`], part of this) and its requests
/// answered. Those still running then are left to run beside the rest.
pub const HTTP: Duration = Duration::from_secs(4);
/// When the forwarding unit's last egress meter write ends (the calls'
/// sockets are closed by then; docs/decisions/0028, *Monthly quota*).
pub const SFU_METER: Duration = Duration::from_millis(4_500);
/// When waiting for joins and redemptions to settle ends.
pub const JOINS: Duration = Duration::from_secs(7);
/// When draining the notification queue ends.
pub const NOTIFICATIONS: Duration = Duration::from_secs(8);
/// When waiting for recovery mail already in hand ends.
pub const MAIL: Duration = Duration::from_millis(8_500);
/// When draining the push queue ends.
pub const PUSHES: Duration = Duration::from_secs(9);
/// When the guest-upgrade fence's last round, the last step, ends: after
/// the queues above, whose jobs write rows naming guests
/// (`upgrade::Upgrades::fence_at_shutdown`).
pub const FENCE: Duration = Duration::from_millis(9_500);
/// Within this, a shutdown has ended.
pub const WITHIN: Duration = Duration::from_secs(10);

/// Run `server` until it ends, or until [`HTTP`] after the shutdown `began`
/// says started, whichever is first: a request that never ends must not
/// hold the shutdown up. Answers the server's result and when the shutdown
/// began.
pub async fn serve(
    server: impl Future<Output = io::Result<()>>,
    began: oneshot::Receiver<Instant>,
) -> (io::Result<()>, Instant) {
    tokio::pin!(server);
    let began = tokio::select! {
        ended = &mut server => return (ended, Instant::now()),
        // Without one, the server's own graceful shutdown is gone too.
        began = began => began.unwrap_or_else(|_| Instant::now()),
    };
    let ended = timeout_at(began + HTTP, server).await;
    if ended.is_err() {
        tracing::warn!("shutting down with requests not answered");
    }
    (ended.unwrap_or(Ok(())), began)
}

/// Wait for `work` until `by` after the shutdown `began`: whether it ended.
pub async fn wait(began: Instant, by: Duration, work: impl Future<Output = ()>) -> bool {
    timeout_at(began + by, work).await.is_ok()
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn every_step_hanging_ends_within_the_limit() {
        let (tx, began) = oneshot::channel();
        let signalled = Instant::now() + Duration::from_secs(60);
        tokio::spawn(async move {
            tokio::time::sleep_until(signalled).await;
            let _ = tx.send(Instant::now());
        });
        let (ended, began) = serve(pending(), began).await;
        assert!(ended.is_ok());
        assert_eq!(began, signalled);
        assert_eq!(began.elapsed(), HTTP);
        for by in [SFU_METER, JOINS, NOTIFICATIONS, MAIL, PUSHES, FENCE] {
            assert!(!wait(began, by, pending()).await);
            assert_eq!(began.elapsed(), by);
        }
        assert!(began.elapsed() < WITHIN);
        let sockets = crate::ws::WsConfig::default().shutdown_grace;
        assert!(sockets < HTTP, "no time left to answer requests");
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_that_ends_is_not_waited_out() {
        let (tx, began) = oneshot::channel();
        tx.send(Instant::now()).unwrap();
        let server = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Err(io::Error::other("the server's own"))
        };
        let (ended, began) = serve(server, began).await;
        assert_eq!(ended.unwrap_err().to_string(), "the server's own");
        assert!(wait(began, JOINS, async {}).await);
        assert_eq!(began.elapsed(), Duration::from_secs(1));
    }
}
