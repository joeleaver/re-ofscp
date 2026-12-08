//! Real-time presence at the edges of a subject's life, on a real
//! rhypedb-server (spec §7.5, §6.1, §6.4; docs/decisions/0037): a subject
//! whose account is disabled stops being one, a fan-out or snapshot that
//! cannot evaluate the policy fails closed, presence commands are
//! `service_unavailable` once presence is gone, and a heartbeat timeout
//! takes the subject offline like a close.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use common::accounts::{EnvOptions, env_with};
use common::groups::{call, local};
use common::presence::{
    QUIET, connect, error, event, hidden, put_presence, put_privacy, rest_presence, serve_env,
    subscribe, subscribe_cmd, update_of,
};
use common::ws::{fast_config, serve};
use re_ofscp_server::privacy::seams::RelFuture;
use re_ofscp_server::privacy::{GroupMemberships, RelError, Relationships, Viewer};
use re_ofscp_server::profiles::Profiles;
use re_ofscp_server::router;
use re_ofscp_server::ws::{Hub, HubPresence, Seams};
use re_ofscp_types::Actor;
use serde_json::json;

const ALICE: &str = "alice@providera.com";
const CAROL: &str = "carol@providera.com";

#[tokio::test]
async fn a_disabled_subject_is_hidden_once_and_its_subscriptions_end() {
    // A cap of one presence subscription: bob can subscribe to carol after
    // alice is disabled only if alice's subscription really ended.
    let mut config = fast_config();
    config.limits.max_presence_subscriptions = 1;
    let env = env_with(EnvOptions {
        ws_config: Some(config),
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    local(&env, "carol").await;
    put_privacy(&env, &alice, json!({"presenceVisibility": "public"})).await;
    let addr = serve_env(&env).await;
    let _a = connect(addr, &alice).await;
    let mut b = connect(addr, &bob).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(subscribe(&mut b, &[ALICE]).await, [online]);
    // The cap is full.
    let cmd = subscribe_cmd(&mut b, &[CAROL]).await;
    assert_eq!(error(&mut b, &cmd).await["code"], "subscription_limit");

    let user = env
        .state
        .accounts
        .store
        .find_user("alice")
        .await
        .unwrap()
        .unwrap();
    env.state.accounts.disable_account(&user, 0).await.unwrap();
    // Hidden once, then nothing: the subscription is gone, as REST now
    // answers `404`.
    assert_eq!(update_of(&mut b, ALICE).await, hidden());
    assert!(b.silent_for(QUIET).await);
    let (status, _) = call(&env, Some(&bob), "GET", "/api/users/alice/presence", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Her subscription no longer counts against the cap.
    assert_eq!(subscribe(&mut b, &[CAROL]).await, [hidden()]);
    // A fresh subscribe refuses her as REST does.
    let cmd = subscribe_cmd(&mut b, &[ALICE]).await;
    let e = error(&mut b, &cmd).await;
    assert_eq!(e["code"], "not_found");
    assert_eq!(e["details"]["users"], json!([ALICE]));
    assert!(b.silent_for(QUIET).await);
}

/// Shared groups that can be made to fail.
#[derive(Default)]
struct FlakyGroups {
    failing: AtomicBool,
}

impl GroupMemberships for FlakyGroups {
    fn share_a_group<'a>(&'a self, _: &'a Actor, _: &'a Actor) -> RelFuture<'a, bool> {
        let failing = self.failing.load(Ordering::SeqCst);
        Box::pin(async move {
            if failing {
                Err(RelError("memberships unavailable".into()))
            } else {
                Ok(true)
            }
        })
    }

    fn groups_visible_to<'a>(&'a self, _: &'a Actor, _: &'a Viewer) -> RelFuture<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn a_fan_out_that_cannot_evaluate_the_policy_fails_closed() {
    let groups = Arc::new(FlakyGroups::default());
    let env = env_with(EnvOptions {
        groups: Some(groups.clone()),
        ..Default::default()
    })
    .await;
    // `sharedGroups` (the default), answered by the flaky seam.
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let addr = serve_env(&env).await;
    let _a = connect(addr, &alice).await;
    let mut b = connect(addr, &bob).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(subscribe(&mut b, &[ALICE]).await, [online]);

    // The policy cannot be evaluated: after its retries (1 s, then 2 s)
    // the fan-out sends the uniform offline presence, never the new one.
    groups.failing.store(true, Ordering::SeqCst);
    put_presence(&env, &alice, json!({"availability": "dnd"})).await;
    assert_eq!(update_of(&mut b, ALICE).await, hidden());

    // Once it can be evaluated again, the next change sends the real one.
    groups.failing.store(false, Ordering::SeqCst);
    put_presence(&env, &alice, json!({"availability": "away"})).await;
    let away = json!({"availability": "away", "metadata": []});
    assert_eq!(update_of(&mut b, ALICE).await, away);
    assert_eq!(rest_presence(&env, &bob, "alice").await, away);
}

#[tokio::test]
async fn a_snapshot_that_cannot_be_read_names_the_entry_as_listed() {
    let groups = Arc::new(FlakyGroups::default());
    let env = env_with(EnvOptions {
        groups: Some(groups.clone()),
        ..Default::default()
    })
    .await;
    // `sharedGroups` (the default), answered by the flaky seam.
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let addr = serve_env(&env).await;
    let _a = connect(addr, &alice).await;
    let mut b = connect(addr, &bob).await;

    // Alice, spelled with a trailing dot: acknowledged as her canonical
    // actor, but `unavailable` names the entry exactly as listed.
    groups.failing.store(true, Ordering::SeqCst);
    let listed = "alice@providera.com.";
    let cmd = subscribe_cmd(&mut b, &[listed]).await;
    let ack = event(&mut b).await;
    assert_eq!(ack["type"], "presence.subscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);
    assert_eq!(ack["data"]["users"], json!([ALICE]));
    let e = error(&mut b, &cmd).await;
    assert_eq!(
        (&e["code"], &e["status"]),
        (&json!("service_unavailable"), &json!(503))
    );
    assert_eq!(e["details"]["users"], json!([listed]));
    assert!(b.silent_for(QUIET).await);

    // She stays subscribed: her next change reaches bob.
    groups.failing.store(false, Ordering::SeqCst);
    put_presence(&env, &alice, json!({"availability": "away"})).await;
    let away = json!({"availability": "away", "metadata": []});
    assert_eq!(update_of(&mut b, ALICE).await, away);
}

#[tokio::test]
async fn once_presence_is_gone_its_commands_are_service_unavailable() {
    let env = env_with(EnvOptions::default()).await;
    local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    // A hub whose profiles are dropped, as at shutdown: the hub holds them
    // weakly, so nothing else keeps them alive.
    let state = &env.state;
    let hub = Arc::new(Hub::new(
        fast_config(),
        state.verifier.clone(),
        state.config.client_ip_header.clone(),
        state.config.domain.clone(),
        Seams::default(),
    ));
    let profiles = Arc::new(Profiles::new(
        state.config.domain.clone(),
        state.db.clone(),
        Relationships::default(),
        hub.clone(),
        Arc::new(HubPresence(Arc::downgrade(&hub))),
    ));
    hub.attach_profiles(&profiles);
    drop(profiles);
    let mut app = state.clone();
    app.ws = hub;
    let addr = serve(router(app)).await;
    let mut b = connect(addr, &bob).await;

    let cmd = subscribe_cmd(&mut b, &[ALICE]).await;
    let e = error(&mut b, &cmd).await;
    assert_eq!(
        (&e["code"], &e["status"]),
        (&json!("service_unavailable"), &json!(503))
    );
    let cmd = b
        .command("presence.set", json!({"availability": "away"}))
        .await;
    let e = error(&mut b, &cmd).await;
    assert_eq!(
        (&e["code"], &e["status"]),
        (&json!("service_unavailable"), &json!(503))
    );
    assert!(b.silent_for(QUIET).await);
}

#[tokio::test]
async fn a_heartbeat_timeout_takes_the_subject_offline() {
    let mut config = fast_config();
    config.ping_interval = Duration::from_millis(300);
    config.idle_timeout = Duration::from_millis(1500);
    let env = env_with(EnvOptions {
        ws_config: Some(config),
        ..Default::default()
    })
    .await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    put_privacy(&env, &alice, json!({"presenceVisibility": "public"})).await;
    let addr = serve_env(&env).await;
    // Bob's client answers pings while it waits for events.
    let mut b = connect(addr, &bob).await;
    assert_eq!(subscribe(&mut b, &[ALICE]).await, [hidden()]);
    // Alice's connection is never read again, so it never answers a ping.
    let _a = connect(addr, &alice).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(update_of(&mut b, ALICE).await, online);
    let off = update_of(&mut b, ALICE).await;
    assert_eq!(off["availability"], "offline", "{off}");
    assert!(off["lastSeen"].is_string(), "{off}");
}
