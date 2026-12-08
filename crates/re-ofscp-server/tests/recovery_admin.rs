//! Admin-issued recovery tokens (docs/decisions/0033), and a saturated
//! mail queue (§4.1.3, lost-conn/ofscp#71).

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::{Method, StatusCode, header};
use common::accounts::{EnvOptions, env, env_with, login};
use common::admin::{admin_with_role, advance, audit, call, owner};
use common::groups::local_guest;
use common::recovery::{account, confirm, recover};
use re_ofscp_server::mail::{Mail, MailSender, SendError, SendFuture};
use re_ofscp_server::recovery::delivery::{QUEUE_CAPACITY, QUEUE_FULL_RETRY_SECS};
use re_ofscp_server::recovery::tokens::Kind;
use tokio::sync::Semaphore;

const PATH: &str = "/api/admin/accounts/alice/recovery-token";

#[tokio::test]
async fn an_operator_issues_a_token_that_works_without_mail() {
    // No mail sender: recovery is not advertised, but an admin's token is
    // still redeemable (the `CONFIRM_SERVED_WITHOUT_MAIL` seam).
    let env = env().await;
    account(&env, "alice", "old password 1", None).await;
    let root = owner(&env).await;
    let ops = admin_with_role(&env, &root, "ops", "operator").await;

    let res = call(&env, Method::POST, PATH, None, &ops).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);
    // Shown once: no cache may keep it.
    assert_eq!(res.headers[header::CACHE_CONTROL], "no-store");
    let token = res.json["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("rt_"));
    assert_eq!(res.json["handle"], "alice");
    assert_eq!(
        res.json["link"],
        format!("https://providera.com/recover?token={token}")
    );
    assert!(res.json["expiresAt"].as_str().unwrap().ends_with('Z'));

    // The audit log names the admin and the token's hash, never the token.
    let entries = audit(&env, &root).await;
    let entry = entries
        .iter()
        .find(|e| e["action"] == "account.recovery_token")
        .unwrap();
    assert_eq!(
        (&entry["admin"], &entry["target"], &entry["outcome"]),
        (&"ops".into(), &"alice".into(), &"ok".into())
    );
    assert!(entry["detail"].as_str().unwrap().starts_with("id "));
    assert!(!entries.iter().any(|e| e.to_string().contains(&token)));

    let (s, _, _) = confirm(&env, &token, "new password 2", "198.51.100.1").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = login(&env, "alice", "new password 2", "198.51.100.2").await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn an_admin_token_expires_within_the_hour_and_supersedes_the_last() {
    let env = env().await;
    account(&env, "alice", "old password 1", None).await;
    let root = owner(&env).await;
    let first = call(&env, Method::POST, PATH, None, &root).await.json["token"].clone();
    let second = call(&env, Method::POST, PATH, None, &root).await.json["token"].clone();
    let (s, j, _) = confirm(
        &env,
        first.as_str().unwrap(),
        "new password 2",
        "198.51.100.1",
    )
    .await;
    assert_eq!(
        (s, j["errorCode"].as_str()),
        (StatusCode::BAD_REQUEST, Some("recovery_token_invalid"))
    );
    advance(&env, 60 * 60);
    let (s, j, _) = confirm(
        &env,
        second.as_str().unwrap(),
        "new password 2",
        "198.51.100.1",
    )
    .await;
    assert_eq!(
        (s, j["errorCode"].as_str()),
        (StatusCode::BAD_REQUEST, Some("recovery_token_invalid"))
    );
}

#[tokio::test]
async fn only_operators_issue_and_only_for_active_full_accounts() {
    let env = env().await;
    account(&env, "alice", "old password 1", None).await;
    account(&env, "carol", "carol password", None).await;
    let carol = env
        .state
        .accounts
        .store
        .find_user("carol")
        .await
        .unwrap()
        .unwrap();
    env.state
        .accounts
        .disable_account(&carol, env.state.verifier.now())
        .await
        .unwrap();
    let guest = local_guest(&env).await;
    let guest_handle = guest.actor.split_once('@').unwrap().0.to_owned();
    let root = owner(&env).await;
    let viewer = admin_with_role(&env, &root, "viewer", "read_only").await;

    let res = call(&env, Method::POST, PATH, None, &viewer).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    for (handle, status) in [
        ("nobody", StatusCode::NOT_FOUND),
        ("carol", StatusCode::CONFLICT),
        (guest_handle.as_str(), StatusCode::CONFLICT),
    ] {
        let path = format!("/api/admin/accounts/{handle}/recovery-token");
        let res = call(&env, Method::POST, &path, None, &root).await;
        assert_eq!(res.status, status, "{handle}: {}", res.json);
    }
    let failed = audit(&env, &root)
        .await
        .iter()
        .filter(|e| e["action"] == "account.recovery_token" && e["outcome"] != "ok")
        .count();
    assert_eq!(failed, 4);
}

/// A sender whose sends wait for a permit, so the queue behind it fills;
/// once let through, a send fails if `fail` is set. `entered` counts the
/// sends begun: with one worker, which handles one request at a time, a
/// second begun means the first was wholly dealt with.
#[derive(Debug)]
struct Stuck {
    gate: Semaphore,
    entered: AtomicUsize,
    fail: bool,
}

impl Stuck {
    fn new(fail: bool) -> Self {
        Self {
            gate: Semaphore::new(0),
            entered: AtomicUsize::new(0),
            fail,
        }
    }
}

impl MailSender for Stuck {
    fn send<'a>(&'a self, _: &'a Mail) -> SendFuture<'a> {
        Box::pin(async move {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let _ = self.gate.acquire().await;
            if self.fail {
                return Err(SendError::Transport("connection refused".to_owned()));
            }
            Ok(())
        })
    }
}

/// Wait until `count` reaches `n`; panics after a few seconds.
async fn wait_until(count: &AtomicUsize, n: usize) {
    for _ in 0..500 {
        if count.load(Ordering::SeqCst) >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for the mail worker");
}

#[tokio::test]
async fn a_failed_send_spares_an_admin_token_issued_during_it() {
    let stuck = Arc::new(Stuck::new(true));
    let env = env_with(EnvOptions {
        mail: Some(stuck.clone()),
        vars: vec![("RECOVERY_MAIL_WORKERS", "1".to_owned())],
        ..EnvOptions::default()
    })
    .await;
    account(&env, "alice", "old password 1", Some("alice@mail.example")).await;
    account(&env, "bob", "bob password 1", Some("bob@mail.example")).await;
    let root = owner(&env).await;
    let (s, _, _) = recover(&env, "alice", "198.51.100.1").await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_until(&stuck.entered, 1).await;

    // While the mail hangs, an admin issues a token (superseding the
    // mailed one); then the mail fails.
    let res = call(&env, Method::POST, PATH, None, &root).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.json);
    let token = res.json["token"].as_str().unwrap().to_owned();
    stuck.gate.add_permits(1);
    // Bob's mail is begun only once alice's failure has been dealt with.
    let (s, _, _) = recover(&env, "bob", "198.51.100.3").await;
    assert_eq!(s, StatusCode::ACCEPTED);
    wait_until(&stuck.entered, 2).await;

    let (s, j, _) = confirm(&env, &token, "new password 2", "198.51.100.2").await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{j}");
    // Let bob's send, and any after it, through.
    stuck.gate.close();
}

#[tokio::test]
async fn a_full_queue_is_unavailable_for_every_handle_alike() {
    let stuck = Arc::new(Stuck::new(false));
    let env = env_with(EnvOptions {
        mail: Some(stuck.clone()),
        vars: vec![("RECOVERY_MAIL_WORKERS", "2".to_owned())],
        ..EnvOptions::default()
    })
    .await;
    account(&env, "alice", "alice password", Some("alice@mail.example")).await;
    account(&env, "bob", "bob password", Some("bob@mail.example")).await;
    let ip = |n: usize| format!("10.0.{}.{}", n / 250, n % 250 + 1);
    // Each worker takes one and waits on its send, both at once (a hung
    // send holds up only its own worker); the rest queue.
    for (n, handle) in ["alice", "bob"].into_iter().enumerate() {
        let (s, _, _) = recover(&env, handle, &ip(n)).await;
        assert_eq!(s, StatusCode::ACCEPTED);
    }
    wait_until(&stuck.entered, 2).await;
    for n in 2..QUEUE_CAPACITY + 2 {
        let (s, _, _) = recover(&env, "nobody", &ip(n)).await;
        assert_eq!(s, StatusCode::ACCEPTED, "{n}");
    }
    for handle in ["alice", "nobody"] {
        let (s, j, retry) = recover(&env, handle, &ip(QUEUE_CAPACITY + 2)).await;
        assert_eq!(
            (s, j["errorCode"].as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, Some("service_unavailable"))
        );
        assert_eq!(retry, Some(QUEUE_FULL_RETRY_SECS.to_string()));
    }
    stuck.gate.add_permits(Semaphore::MAX_PERMITS);
}

#[tokio::test]
async fn concurrent_issues_leave_exactly_one_live_token() {
    let env = env().await;
    let tokens = env.state.recovery.tokens().clone();
    let now = env.state.verifier.now();
    // Mailed and admin tokens for one account, issued all at once.
    let mut issues = tokio::task::JoinSet::new();
    for n in 0..8 {
        let tokens = tokens.clone();
        let kind = if n % 2 == 0 { Kind::Email } else { Kind::Admin };
        issues.spawn(async move { tokens.issue("alice", kind, "root", now).await.unwrap() });
    }
    // Every issue has finished before any token is looked at.
    let issued = issues.join_all().await;
    let mut live = 0;
    for i in &issued {
        if tokens
            .find_live(&i.token_hash, now)
            .await
            .unwrap()
            .is_some()
        {
            live += 1;
        }
    }
    assert_eq!(live, 1);
}

#[tokio::test]
async fn of_tokens_issued_at_once_only_one_resets_the_password() {
    let env = env().await;
    account(&env, "alice", "old password 1", None).await;
    let tokens = env.state.recovery.tokens().clone();
    let now = env.state.verifier.now();
    let mut issues = tokio::task::JoinSet::new();
    for n in 0..8 {
        let tokens = tokens.clone();
        let kind = if n % 2 == 0 { Kind::Email } else { Kind::Admin };
        issues.spawn(async move { tokens.issue("alice", kind, "root", now).await.unwrap() });
    }
    let issued = issues.join_all().await;
    // Every one of them presented at once, each with its own password.
    let confirms = issued.iter().enumerate().map(|(n, i)| {
        let env = &env;
        async move {
            let password = format!("new password {n}");
            let (s, _, _) = confirm(env, &i.token, &password, &format!("198.51.100.{n}")).await;
            (s, password)
        }
    });
    let results = futures_util::future::join_all(confirms).await;
    let won: Vec<_> = results
        .iter()
        .filter(|(s, _)| *s == StatusCode::NO_CONTENT)
        .collect();
    assert_eq!(won.len(), 1, "{results:?}");
    let (s, _, _) = login(&env, "alice", &won[0].1, "198.51.100.200").await;
    assert_eq!(s, StatusCode::OK);
}
