//! Real-time presence over the WebSocket, on a real rhypedb-server (spec
//! §7.5, §6.4; docs/decisions/0037): `presence.subscribe` and its
//! refusals, `presence.unsubscribe`, `presence.set` and `PUT
//! /api/me/presence` fanning out, connection-derived online/offline with
//! `lastSeen`, and the presence subscription cap. Visibility filtering is
//! in tests/ws_presence_privacy.rs.

mod common;

use common::accounts::{EnvOptions, env_with};
use common::groups::{Party, env_with_remotes, local};
use common::harness::SIGNED_AT;
use common::presence::{
    QUIET, connect, error, event, hidden, put_presence, put_privacy, rest_presence, serve_env,
    snapshots, subscribe, subscribe_cmd, update_of,
};
use common::ws::fast_config;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;

const ALICE: &str = "alice@providera.com";

/// The instant an RFC 3339 `lastSeen` names, as unix seconds.
fn unix(v: &Value) -> i64 {
    time::OffsetDateTime::parse(v.as_str().unwrap(), &Rfc3339)
        .unwrap()
        .unix_timestamp()
}

/// Local users `handles`, alice's presence public.
async fn parties(env: &common::accounts::Env, handles: &[&str]) -> Vec<Party> {
    let mut out = Vec::new();
    for h in handles {
        out.push(local(env, h).await);
    }
    put_privacy(env, &out[0], json!({"presenceVisibility": "public"})).await;
    out
}

#[tokio::test]
async fn subscribe_acks_then_snapshots_each_user_as_rest_shows_them() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob", "carol"]).await;
    put_privacy(&env, &p[2], json!({"presenceVisibility": "public"})).await;
    let addr = serve_env(&env).await;
    let _alice = connect(addr, &p[0]).await;
    let mut bob = connect(addr, &p[1]).await;

    // Non-canonical spellings name the same users; the ack and the
    // snapshots use the canonical actor.
    let cmd = subscribe_cmd(&mut bob, &["alice", "carol@PROVIDERA.COM", ALICE]).await;
    let ack = event(&mut bob).await;
    assert_eq!(ack["type"], "presence.subscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);
    assert_eq!(ack["data"]["users"], json!([ALICE, "carol@providera.com"]));
    let got = snapshots(&mut bob, &[ALICE, "carol@providera.com"]).await;
    assert_eq!(got[0], json!({"availability": "online", "metadata": []}));
    assert_eq!(got[1], hidden());
    // The REST endpoint gives the same viewer the same values (§7.5).
    assert_eq!(rest_presence(&env, &p[1], "alice").await, got[0]);
    assert_eq!(rest_presence(&env, &p[1], "carol").await, got[1]);
    assert!(bob.silent_for(QUIET).await);
}

#[tokio::test]
async fn refused_users_get_one_not_found_naming_them_after_the_ack() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob", "carol"]).await;
    let carol = env
        .state
        .accounts
        .store
        .find_user("carol")
        .await
        .unwrap()
        .unwrap();
    env.state.accounts.disable_account(&carol, 0).await.unwrap();
    let addr = serve_env(&env).await;
    let mut bob = connect(addr, &p[1]).await;

    let listed = [
        "alice",
        "nobody@providera.com",
        "dave@providerb.com",
        "not a handle",
        "carol",
    ];
    let cmd = subscribe_cmd(&mut bob, &listed).await;
    let ack = event(&mut bob).await;
    assert_eq!(ack["type"], "presence.subscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);
    assert_eq!(ack["data"]["users"], json!([ALICE]));
    assert_eq!(update_of(&mut bob, ALICE).await, hidden());
    let e = error(&mut bob, &cmd).await;
    assert_eq!(
        (&e["code"], &e["status"]),
        (&json!("not_found"), &json!(404))
    );
    let mut refused: Vec<String> = serde_json::from_value(e["details"]["users"].clone()).unwrap();
    refused.sort();
    let mut want = listed[1..].to_vec();
    want.sort_unstable();
    assert_eq!(refused, want);
    assert!(bob.silent_for(QUIET).await);

    // Refused users get no updates.
    put_privacy(&env, &p[0], json!({"presenceVisibility": "nobody"})).await;
    assert!(bob.silent_for(QUIET).await);
}

#[tokio::test]
async fn when_every_user_is_refused_only_the_error_is_sent() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob"]).await;
    let addr = serve_env(&env).await;
    let mut bob = connect(addr, &p[1]).await;
    let cmd = subscribe_cmd(&mut bob, &["ghost", "eve@providerb.com"]).await;
    let e = error(&mut bob, &cmd).await;
    assert_eq!(e["code"], "not_found");
    assert_eq!(e["details"]["users"], json!(["ghost", "eve@providerb.com"]));
    assert!(bob.silent_for(QUIET).await);

    // A malformed command is a bad request, not a refusal.
    for data in [json!({"users": []}), json!({"users": "alice"}), json!({})] {
        let cmd = bob.command("presence.subscribe", data).await;
        assert_eq!(error(&mut bob, &cmd).await["code"], "bad_request");
    }
}

#[tokio::test]
async fn unsubscribe_acks_and_stops_updates() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob"]).await;
    let addr = serve_env(&env).await;
    let mut bob = connect(addr, &p[1]).await;
    subscribe(&mut bob, &[ALICE]).await;

    let cmd = bob
        .command("presence.unsubscribe", json!({"users": ["alice", "ghost"]}))
        .await;
    let ack = event(&mut bob).await;
    assert_eq!(ack["type"], "presence.unsubscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);
    assert_eq!(ack["data"]["users"], json!([ALICE, "ghost@providera.com"]));
    put_presence(&env, &p[0], json!({"availability": "dnd"})).await;
    let _alice = connect(addr, &p[0]).await;
    assert!(bob.silent_for(QUIET).await);
}

#[tokio::test]
async fn presence_set_is_a_full_replace_that_fans_out() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob"]).await;
    let addr = serve_env(&env).await;
    let mut alice = connect(addr, &p[0]).await;
    let mut bob = connect(addr, &p[1]).await;
    subscribe(&mut bob, &[ALICE]).await;

    alice
        .command(
            "presence.set",
            json!({"availability": "dnd", "status": "In a meeting"}),
        )
        .await;
    let dnd = json!({"availability": "dnd", "status": "In a meeting", "metadata": []});
    assert_eq!(update_of(&mut bob, ALICE).await, dnd);
    assert_eq!(rest_presence(&env, &p[1], "alice").await, dnd);
    // Success is silent for the setter (§7.5 defines no acknowledgement).
    assert!(alice.silent_for(QUIET).await);

    // Absent status clears it.
    alice
        .command("presence.set", json!({"availability": "away"}))
        .await;
    let away = json!({"availability": "away", "metadata": []});
    assert_eq!(update_of(&mut bob, ALICE).await, away);

    // `offline` is derived, never set; a bad status is refused too. Both
    // change nothing.
    for data in [
        json!({"availability": "offline"}),
        json!({"status": "no availability"}),
        json!({"availability": "online", "status": "x".repeat(201)}),
        json!({"availability": "online", "status": "two\nlines"}),
    ] {
        let cmd = alice.command("presence.set", data).await;
        let e = error(&mut alice, &cmd).await;
        assert_eq!(
            (&e["code"], &e["status"]),
            (&json!("bad_request"), &json!(400))
        );
    }
    assert!(bob.silent_for(QUIET).await);
    assert_eq!(rest_presence(&env, &p[1], "alice").await, away);

    // Setting the same presence again sends nothing new.
    alice
        .command("presence.set", json!({"availability": "away"}))
        .await;
    assert!(bob.silent_for(QUIET).await);
}

#[tokio::test]
async fn a_rest_presence_put_fans_out_too() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob"]).await;
    let addr = serve_env(&env).await;
    let _alice = connect(addr, &p[0]).await;
    let mut bob = connect(addr, &p[1]).await;
    subscribe(&mut bob, &[ALICE]).await;
    let own = put_presence(
        &env,
        &p[0],
        json!({"availability": "away", "status": "brb"}),
    )
    .await;
    let away = json!({"availability": "away", "status": "brb", "metadata": []});
    assert_eq!(own, away);
    assert_eq!(update_of(&mut bob, ALICE).await, away);
}

#[tokio::test]
async fn connections_drive_online_and_offline_with_last_seen() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob"]).await;
    let addr = serve_env(&env).await;
    let mut bob = connect(addr, &p[1]).await;
    assert_eq!(subscribe(&mut bob, &[ALICE]).await, [hidden()]);

    let first = connect(addr, &p[0]).await;
    let online = json!({"availability": "online", "metadata": []});
    assert_eq!(update_of(&mut bob, ALICE).await, online);
    // A second connection changes nothing; nor does closing one of two.
    let second = connect(addr, &p[0]).await;
    assert!(bob.silent_for(QUIET).await);
    drop(first);
    assert!(bob.silent_for(QUIET).await);
    assert_eq!(rest_presence(&env, &p[1], "alice").await, online);

    // The last one closing: offline, `lastSeen` that moment.
    env.clock.set(SIGNED_AT + time::Duration::seconds(90));
    drop(second);
    let off = update_of(&mut bob, ALICE).await;
    assert_eq!(off["availability"], "offline", "{off}");
    assert_eq!(unix(&off["lastSeen"]), SIGNED_AT.unix_timestamp() + 90);
    assert_eq!(rest_presence(&env, &p[1], "alice").await, off);

    // Back online, `lastSeen` is kept.
    let _again = connect(addr, &p[0]).await;
    let back = update_of(&mut bob, ALICE).await;
    assert_eq!(back["availability"], "online", "{back}");
    assert_eq!(back["lastSeen"], off["lastSeen"]);
}

#[tokio::test]
async fn an_explicit_away_or_dnd_and_status_survive_reconnects() {
    let env = env_with_remotes(&[]).await;
    let p = parties(&env, &["alice", "bob"]).await;
    let addr = serve_env(&env).await;
    let mut bob = connect(addr, &p[1]).await;
    subscribe(&mut bob, &[ALICE]).await;
    let mut alice = connect(addr, &p[0]).await;
    assert_eq!(update_of(&mut bob, ALICE).await["availability"], "online");
    alice
        .command(
            "presence.set",
            json!({"availability": "dnd", "status": "focus"}),
        )
        .await;
    assert_eq!(update_of(&mut bob, ALICE).await["availability"], "dnd");

    drop(alice);
    let off = update_of(&mut bob, ALICE).await;
    assert_eq!(
        (&off["availability"], &off["status"]),
        (&json!("offline"), &json!("focus"))
    );
    let _alice = connect(addr, &p[0]).await;
    let back = update_of(&mut bob, ALICE).await;
    assert_eq!(
        (&back["availability"], &back["status"]),
        (&json!("dnd"), &json!("focus"))
    );
}

#[tokio::test]
async fn the_presence_cap_counts_only_accepted_users_all_or_none() {
    let env = env_with(EnvOptions {
        ws_config: Some(fast_config()),
        ..Default::default()
    })
    .await;
    // fast_config allows 10 presence subscriptions per connection.
    let names: Vec<String> = (0..11).map(|i| format!("user{i:02}")).collect();
    let mut users = Vec::new();
    for n in &names {
        users.push(local(&env, n).await);
    }
    let addr = serve_env(&env).await;
    let mut c = connect(addr, &users[0]).await;
    let actors: Vec<String> = names.iter().map(|n| format!("{n}@providera.com")).collect();
    let all: Vec<&str> = actors.iter().map(String::as_str).collect();

    // More distinct users than the whole cap: refused before any lookup.
    let cmd = subscribe_cmd(&mut c, &all).await;
    assert_eq!(error(&mut c, &cmd).await["code"], "subscription_limit");
    assert!(c.silent_for(QUIET).await);

    // Refused users do not count against it.
    let mut first: Vec<&str> = all[..8].to_vec();
    first.extend(["ghost1", "ghost2"]);
    let cmd = subscribe_cmd(&mut c, &first).await;
    let ack = event(&mut c).await;
    assert_eq!(ack["data"]["users"], json!(all[..8]));
    snapshots(&mut c, &all[..8]).await;
    assert_eq!(error(&mut c, &cmd).await["code"], "not_found");

    // Past the room left: nothing subscribed, one answer.
    let cmd = subscribe_cmd(&mut c, &all[7..]).await;
    assert_eq!(error(&mut c, &cmd).await["code"], "subscription_limit");
    assert!(c.silent_for(QUIET).await);

    // An existing subscription counts once.
    subscribe(&mut c, &all[6..10]).await;
    assert!(c.silent_for(QUIET).await);
}
