//! Account recovery against a fake mail sender (tests/recovery*.rs; §4.1.3,
//! lost-conn/ofscp#71).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use re_ofscp_server::mail::{Mail, MailSender, SendError, SendFuture};
use serde_json::{Value, json};

use super::accounts::{Env, EnvOptions, env_with, post_json};
use super::harness::{SIGNED_AT, send};

/// A [`MailSender`] that keeps what it is given, or fails every send while
/// `failing` is set.
#[derive(Debug, Default)]
pub struct FakeMail {
    sent: Mutex<Vec<Mail>>,
    attempted: Mutex<Vec<Mail>>,
    pub failing: AtomicBool,
}

impl FakeMail {
    /// Wait until `n` sends have been attempted in all, failed ones
    /// included, and return them.
    pub async fn wait_for_attempts(&self, n: usize) -> Vec<Mail> {
        for _ in 0..500 {
            let tried = self.attempted.lock().unwrap().clone();
            if tried.len() >= n {
                return tried;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {n} send attempts");
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<Mail> {
        self.sent.lock().unwrap().clone()
    }

    /// Wait until `n` mails have been sent in all (the worker sends after
    /// the response); panics after a few seconds.
    pub async fn wait_for(&self, n: usize) -> Vec<Mail> {
        for _ in 0..500 {
            let sent = self.sent();
            if sent.len() >= n {
                return sent;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {n} mails, got {}", self.sent().len());
    }
}

impl MailSender for FakeMail {
    fn send<'a>(&'a self, mail: &'a Mail) -> SendFuture<'a> {
        Box::pin(async move {
            self.attempted.lock().unwrap().push(mail.clone());
            if self.failing.load(Ordering::SeqCst) {
                return Err(SendError::Transport("connection refused".to_owned()));
            }
            self.sent.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

/// A provider with `mail` as its sender and one recovery-mail worker, so
/// requests are handled strictly in turn: a mail sent means every request
/// queued before it was wholly dealt with. (tests/recovery_admin.rs runs a
/// pool.)
pub async fn env_with_mail(mail: &Arc<FakeMail>) -> Env {
    env_with(EnvOptions {
        mail: Some(mail.clone()),
        vars: vec![("RECOVERY_MAIL_WORKERS", "1".to_owned())],
        ..EnvOptions::default()
    })
    .await
}

/// A full account `handle` with `password` and, if given, a recovery
/// address.
pub async fn account(env: &Env, handle: &str, password: &str, email: Option<&str>) {
    let hash = env.state.accounts.passwords.hash(password).await.unwrap();
    env.state
        .accounts
        .store
        .create_user(
            handle,
            "Some Name",
            &hash,
            email,
            SIGNED_AT.unix_timestamp(),
        )
        .await
        .unwrap();
}

/// `POST /api/auth/recover` with `body` from `ip`: status, JSON, raw body,
/// `Retry-After`.
pub async fn recover_body(
    env: &Env,
    body: Value,
    ip: &str,
) -> (StatusCode, Value, String, Option<String>) {
    send(&env.app, post_json("/api/auth/recover", body, ip)).await
}

/// `POST /api/auth/recover` for `handle` from `ip`.
pub async fn recover(env: &Env, handle: &str, ip: &str) -> (StatusCode, Value, Option<String>) {
    let (s, j, _, r) = recover_body(env, json!({ "handle": handle }), ip).await;
    (s, j, r)
}

/// `POST /api/auth/recover/confirm` from `ip`: status, JSON, raw body.
pub async fn confirm(
    env: &Env,
    token: &str,
    new_password: &str,
    ip: &str,
) -> (StatusCode, Value, String) {
    let body = json!({ "token": token, "newPassword": new_password });
    let (s, j, t, _) = send(&env.app, post_json("/api/auth/recover/confirm", body, ip)).await;
    (s, j, t)
}

/// The token a recovery mail carries (its link's `token` parameter).
pub fn token_of(mail: &Mail) -> String {
    let (_, rest) = mail.body.split_once("/recover?token=").unwrap();
    rest.lines().next().unwrap().to_owned()
}
