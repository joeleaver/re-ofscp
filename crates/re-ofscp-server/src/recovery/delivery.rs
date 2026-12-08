//! Recovery mail, sent after the response (§4.1.3, lost-conn/ofscp#71;
//! docs/decisions/0033).
//!
//! `POST /api/auth/recover` does no account lookup and no mail exchange of
//! its own: it puts the handle on a bounded queue and answers `202` at
//! once. A small fixed pool of workers here drains it: each looks the
//! account up and, if it can recover
//! (an active full account with a `recoveryEmail`), issues a token and
//! mails it. So the response's status, body and timing are the same
//! whether or not the handle names an account, and whether or not mail is
//! sent (#71: "SHOULD keep the response time the same ... for example by
//! sending mail after responding").
//!
//! The per-account limit is applied in the workers as well, once the
//! account is known to be able to recover: a request past it changes
//! nothing and is answered like any other.
//!
//! The pool is what keeps one slow or hung mail server from stalling every
//! request behind it: a send is bounded by the sender's own timeout
//! (`mail::smtp::SEND_TIMEOUT`), and while some workers wait on one, the
//! others go on. The queue and the pool both stay bounded, so a flood costs
//! memory and connections in proportion to them, not to the flood.
//!
//! A full queue is the provider's mail delivery being saturated as a whole,
//! not anything about one account, and is answered `503` (#71 step 3).
//! Every request is queued, an unknown handle as much as a real one, so how
//! full the queue is does not depend on which handles were asked for.
//!
//! A failed send is logged by kind (never the address, the token or the
//! server's reply) and that one token invalidated; the user asks again. Nothing
//! is retried, so a link that arrives late cannot outlive one asked for
//! since.

use std::sync::Arc;

use tokio::sync::{Mutex, mpsc};

use super::tokens::{Kind, RecoveryTokens};
use crate::accounts::AccountStore;
use crate::mail::{Mail, MailSender};
use crate::ratelimit::RateLimiter;
use crate::signing::Clock;
use re_ofscp_types::Authority;

/// Requests waiting for a worker, at most (besides one in hand per worker).
pub const QUEUE_CAPACITY: usize = 256;

/// Workers sending recovery mail, by default (`RECOVERY_MAIL_WORKERS`).
pub const DEFAULT_WORKERS: usize = 4;

/// Workers allowed at most: each may hold an SMTP connection.
pub const MAX_WORKERS: usize = 32;

/// `Retry-After` for a full queue: about how long the workers take to work
/// through a good part of it.
pub const QUEUE_FULL_RETRY_SECS: u64 = 60;

/// What [`Delivery::enqueue`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enqueued {
    /// A worker will handle it.
    Queued,
    /// The queue is full (or the workers gone): answer `503`.
    Full,
}

/// The sending side of the queue.
#[derive(Debug, Clone)]
pub struct Delivery {
    tx: mpsc::Sender<String>,
}

impl Delivery {
    /// Queue a recovery request for `handle` (already checked against
    /// §2.2.1).
    pub fn enqueue(&self, handle: &str) -> Enqueued {
        match self.tx.try_send(handle.to_owned()) {
            Ok(()) => Enqueued::Queued,
            Err(_) => Enqueued::Full,
        }
    }
}

/// Recovery mails one account is sent at once, at most...
pub const PER_ACCOUNT_BURST: u32 = 3;
/// ...and then per hour. A request past it is still answered `202` and
/// sends nothing, mints nothing and invalidates nothing (#71).
pub const PER_ACCOUNT_PER_HOUR: u32 = 6;
/// Accounts the per-account limit tracks, at most. Only accounts that can
/// recover are tracked (an unknown handle never reaches it), so a flood of
/// made-up handles cannot fill the table.
pub const PER_ACCOUNT_CAPACITY: usize = 100_000;

/// The per-account limit on recovery mail.
pub fn per_account_limit() -> RateLimiter {
    RateLimiter::per_hour(
        PER_ACCOUNT_BURST,
        PER_ACCOUNT_PER_HOUR,
        PER_ACCOUNT_CAPACITY,
    )
}

/// What a worker needs.
#[derive(Clone)]
pub struct Worker {
    /// This provider's authority (the link's host, and the mail's wording).
    pub domain: Authority,
    /// Accounts and their recovery addresses.
    pub accounts: AccountStore,
    /// Token storage.
    pub tokens: RecoveryTokens,
    /// The configured sender.
    pub mail: Arc<dyn MailSender>,
    /// The time.
    pub clock: Arc<dyn Clock>,
    /// The per-account limit ([`per_account_limit`]).
    pub per_account: Arc<RateLimiter>,
}

impl std::fmt::Debug for Worker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker")
            .field("domain", &self.domain)
            .field("mail", &self.mail)
            .finish_non_exhaustive()
    }
}

/// A queue and `workers` workers draining it (at least one), on `runtime`.
/// The workers end when every [`Delivery`] is dropped.
pub fn start(runtime: &tokio::runtime::Handle, worker: Worker, workers: usize) -> Delivery {
    let (tx, rx) = mpsc::channel::<String>(QUEUE_CAPACITY);
    // One receiver, shared: a worker holds the lock only while it waits
    // for the next request, never while it handles one.
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..workers.max(1) {
        let rx = rx.clone();
        let worker = worker.clone();
        runtime.spawn(async move {
            loop {
                let next = rx.lock().await.recv().await;
                let Some(handle) = next else { break };
                worker.handle(&handle).await;
            }
        });
    }
    Delivery { tx }
}

/// The message carrying `token` for `handle` on `domain`. It holds the
/// token (as a link and as a code to paste) and nothing else secret.
pub fn message(domain: &Authority, handle: &str, to: &str, token: &str) -> Mail {
    let minutes = Kind::Email.ttl_secs() / 60;
    Mail {
        to: to.to_owned(),
        subject: format!("Reset your password on {domain}"),
        body: format!(
            "Someone asked to reset the password of the account {handle} on {domain}.\n\
             \n\
             If it was you, open this link within {minutes} minutes to choose a new password:\n\
             \n\
             https://{domain}/recover?token={token}\n\
             \n\
             or enter this recovery code in your app:\n\
             \n\
             {token}\n\
             \n\
             The link works once. Choosing a new password signs every device out of the account.\n\
             \n\
             If you did not ask for this, ignore this mail: your password stays as it is.\n"
        ),
    }
}

impl Worker {
    /// Look `handle` up and, if it can recover, mail it a token.
    async fn handle(&self, handle: &str) {
        let user = match self.accounts.find_user(handle).await {
            Ok(Some(u)) if u.is_active() && !u.is_guest() => u,
            // Unknown, disabled or a guest (no password, §4.8): nothing.
            Ok(_) => return,
            Err(e) => {
                tracing::error!(error = %e, "recovery: account lookup failed");
                return;
            }
        };
        let to = match self.accounts.recovery_email(&user.handle).await {
            Ok(Some(to)) => to,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, "recovery: address lookup failed");
                return;
            }
        };
        let now = self.clock.now().unix_timestamp();
        if self.per_account.check(&user.handle, now).is_err() {
            tracing::info!(handle = %user.handle, "recovery mail withheld: account limit");
            return;
        }
        let issued = match self.tokens.issue(&user.handle, Kind::Email, "", now).await {
            Ok(i) => i,
            Err(e) => {
                tracing::error!(error = %e, "recovery: could not issue a token");
                return;
            }
        };
        let mail = message(&self.domain, &user.handle, &to, &issued.token);
        match self.mail.send(&mail).await {
            Ok(()) => tracing::info!(handle = %user.handle, "recovery mail sent"),
            Err(e) => {
                tracing::warn!(handle = %user.handle, error = %e, "recovery mail not sent");
                // Only this token: one an admin issued during a slow
                // send has superseded it and stays usable.
                if let Err(e) = self.tokens.invalidate(&issued.token_hash).await {
                    tracing::error!(error = %e, "recovery: could not invalidate an unsent token");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_carries_the_link_and_code_and_nothing_else_secret() {
        let domain = Authority::parse_canonical("social.example").unwrap();
        let m = message(&domain, "alice", "alice@mail.example", "rt_abc");
        assert_eq!(m.to, "alice@mail.example");
        assert_eq!(m.subject, "Reset your password on social.example");
        assert!(
            m.body
                .contains("https://social.example/recover?token=rt_abc\n")
        );
        assert!(m.body.contains("\nrt_abc\n"));
        assert!(m.body.contains("within 15 minutes"));
        assert!(m.body.contains("alice"));
        // The address is the envelope's, not repeated in the text.
        assert!(!m.body.contains("alice@mail.example"));
        // Debug shows neither the address nor the token.
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("rt_abc") && !dbg.contains("mail.example"));
    }
}
