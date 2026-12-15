//! Who receives `member.updated` (spec §5.7): a live subscriber who is not
//! a member of the group gets it only when they could read the member in
//! `GET /api/groups/{groupId}/members`: in a `public` or `discoverable`
//! group, the owner and the members whose membership visibility admits
//! them (docs/decisions/0020). Also §8.5: a remote non-member subscribes
//! to exactly the channels it can read (lost-conn/ofscp#46).
//!
//! The absence of an event is shown by a message posted after it: events
//! reach a connection in order, so the outsider's very next event being
//! that message proves nothing came before, and that what an outsider may
//! read is delivered to them as before.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::groups::{
    Env, Party, create_channel, create_group, env_with_remotes, group_body, id, join, local, remote,
};
use common::harness::SIGNED_AT;
use common::members::{kick, leave, members, nickname, set_privacy, set_role};
use common::messages::{self, Chan};
use common::my_groups::hosted;
use common::ws::{Client, serve};
use common::{assert_valid, schema};
use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;
use re_ofscp_types::wire::Member;
use serde_json::{Value, json};

async fn connect(env: &Env, who: &Party) -> Client {
    let addr = serve(env.app.clone()).await;
    let mut c = Client::connect(addr, "10.0.0.2").await;
    c.authenticate(
        &who.actor,
        &who.key_id,
        &who.key,
        SIGNED_AT.unix_timestamp(),
    )
    .await;
    c
}

/// Subscribe to `channel`, expecting it granted.
async fn subscribe(c: &mut Client, channel: &str) {
    let cmd = c.command("subscribe", json!({"channels": [channel]})).await;
    let ack = c.event().await;
    assert_eq!(ack["type"], "subscribed", "{ack}");
    assert_eq!(ack["correlationId"], cmd);
    assert_eq!(ack["data"]["channels"], json!([channel]), "{ack}");
}

/// Post a message and expect it to be the next event `outsider` sees.
async fn only_the_message_arrives(env: &Env, by: &Party, chan: &Chan, outsider: &mut Client) {
    let m = messages::post(env, by, chan, messages::text("marker")).await;
    let e = outsider.event().await;
    assert_eq!(e["type"], "message.created", "{e}");
    assert_eq!(e["data"]["message"]["id"], m["id"], "{e}");
}

/// Every `member.updated` `c` gets before the next message, as
/// `(user, role, nickname)`, each valid against the spec's schema.
async fn updates_before_the_message(c: &mut Client) -> Vec<(Value, Value, Value)> {
    let mut seen = Vec::new();
    loop {
        let e = c.event().await;
        match e["type"].as_str() {
            Some("member.updated") => {
                assert_valid(&schema("ws/member-updated.json"), &e);
                let m = &e["data"]["member"];
                seen.push((
                    m["user"].clone(),
                    m["role"].clone(),
                    m["displayNameOverride"].clone(),
                ));
            }
            Some("message.created") => return seen,
            Some("groups.updated") => {}
            _ => panic!("unexpected {e}"),
        }
    }
}

/// A group and channel of one tier, owned by alice, with mia a member.
struct World {
    env: Env,
    alice: Party,
    mia: Party,
    chan: Chan,
}

impl World {
    async fn new(tier: &str, remotes: &[&Party]) -> Self {
        let env = env_with_remotes(remotes).await;
        let alice = local(&env, "alice").await;
        let mia = local(&env, "mia").await;
        let group = id(&create_group(&env, &alice, group_body("G", tier)).await);
        let body = json!({"type": "text", "tier": tier});
        let channel = id(&create_channel(&env, &alice, &group, body).await);
        join(&env, &group, &mia, "member").await;
        Self {
            env,
            alice,
            mia,
            chan: Chan {
                g: group,
                c: channel,
            },
        }
    }

    /// `who`, connected and subscribed to the channel.
    async fn watching(&self, who: &Party) -> Client {
        let mut c = connect(&self.env, who).await;
        subscribe(&mut c, &self.chan.c).await;
        c
    }

    async fn marker(&self) {
        messages::post(&self.env, &self.alice, &self.chan, messages::text("marker")).await;
    }

    async fn rename_mia(&self, name: &str) {
        let body = json!({ "displayNameOverride": name });
        let (s, m) = nickname(&self.env, &self.mia, &self.chan.g, "mia", body).await;
        assert_eq!(s, StatusCode::OK, "{m}");
    }

    async fn give_mia(&self, role: &str) {
        let (s, m) = set_role(&self.env, &self.alice, &self.chan.g, "mia", role).await;
        assert_eq!(s, StatusCode::OK, "{m}");
    }

    /// Mia hides her memberships from everyone (§6.6).
    async fn hide_mia(&self) {
        set_privacy(
            &self.env,
            &self.mia,
            json!({"membershipVisibility": "nobody"}),
        )
        .await;
    }

    /// Whether `out`'s member list shows mia.
    async fn lists_mia(&self, out: &Party) -> bool {
        let (s, page) = members(&self.env, Some(out), &self.chan.g, "?limit=100").await;
        assert_eq!(s, StatusCode::OK, "{page}");
        let mia = json!(self.mia.actor);
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["user"] == mia)
    }

    /// The outsider `out` is told of a change to mia, whom their member
    /// list shows, on their subscription `c`; once she hides her
    /// memberships, neither the list nor the events show her.
    async fn tells_the_outsider_what_the_list_shows(&self, out: &Party, c: &mut Client) {
        assert!(self.lists_mia(out).await);
        self.rename_mia("M").await;
        self.marker().await;
        let user = json!(self.mia.actor);
        assert_eq!(
            updates_before_the_message(c).await,
            [(user, json!("member"), json!("M"))]
        );
        self.hide_mia().await;
        assert!(!self.lists_mia(out).await);
        self.rename_mia("N").await;
        only_the_message_arrives(&self.env, &self.alice, &self.chan, c).await;
        self.give_mia("admin").await;
        only_the_message_arrives(&self.env, &self.alice, &self.chan, c).await;
    }
}

#[tokio::test]
async fn a_local_non_member_is_told_only_of_members_the_list_shows() {
    for tier in ["public", "discoverable"] {
        let w = World::new(tier, &[]).await;
        let otto = local(&w.env, "otto").await;
        let mut c = w.watching(&otto).await;
        w.tells_the_outsider_what_the_list_shows(&otto, &mut c)
            .await;
    }
}

#[tokio::test]
async fn a_remote_non_member_is_told_only_of_members_the_list_shows() {
    // The local member mia's namesake elsewhere is not a member.
    let other_mia = remote("mia", "providerb.example");
    let w = World::new("public", &[&other_mia]).await;
    let mut c = w.watching(&other_mia).await;
    w.tells_the_outsider_what_the_list_shows(&other_mia, &mut c)
        .await;
}

#[tokio::test]
async fn a_non_member_is_not_told_of_a_remote_member() {
    // A remote member's own setting is unknown here, so the list omits
    // them for non-members, and so do the events (docs/decisions/0020).
    let rita = remote("rita", "providerb.example");
    let w = World::new("public", &[&rita]).await;
    join(&w.env, &w.chan.g, &rita, "member").await;
    let otto = local(&w.env, "otto").await;
    let max = local(&w.env, "max").await;
    join(&w.env, &w.chan.g, &max, "member").await;
    let mut outsider = w.watching(&otto).await;
    let mut member = w.watching(&max).await;
    let (s, page) = members(&w.env, Some(&otto), &w.chan.g, "?limit=100").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let rita_id = json!(rita.actor);
    assert!(
        !page["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["user"] == rita_id)
    );
    let (s, m) = set_role(&w.env, &w.alice, &w.chan.g, &rita.actor, "admin").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    only_the_message_arrives(&w.env, &w.alice, &w.chan, &mut outsider).await;
    // A member is told, after the same marker message.
    let e = member.event().await;
    assert_eq!(e["type"], "member.updated", "{e}");
    assert_eq!(e["data"]["member"]["user"], rita_id, "{e}");
}

#[tokio::test]
async fn a_non_member_is_told_of_the_owner_whatever_their_privacy() {
    // The owner is always listed: of a transfer between two members who
    // hide their memberships, an outsider learns only of the new owner.
    let w = World::new("public", &[]).await;
    w.hide_mia().await;
    set_privacy(&w.env, &w.alice, json!({"membershipVisibility": "nobody"})).await;
    let otto = local(&w.env, "otto").await;
    let mut c = w.watching(&otto).await;
    w.give_mia("owner").await;
    w.marker().await;
    let roles: Vec<_> = updates_before_the_message(&mut c)
        .await
        .into_iter()
        .map(|(user, role, _)| (user, role))
        .collect();
    assert_eq!(roles, [(json!(w.mia.actor), json!("owner"))], "{roles:?}");
}

#[tokio::test]
async fn members_and_the_owner_are_told_on_an_open_channel() {
    let bob = remote("bob", "providerb.example");
    let w = World::new("public", &[&bob]).await;
    let max = local(&w.env, "max").await;
    join(&w.env, &w.chan.g, &max, "member").await;
    join(&w.env, &w.chan.g, &bob, "member").await;
    let mut watchers = Vec::new();
    for who in [&w.alice, &max, &bob] {
        watchers.push(w.watching(who).await);
    }
    w.rename_mia("M").await;
    w.give_mia("admin").await;
    w.marker().await;
    let user = json!(w.mia.actor);
    for c in &mut watchers {
        assert_eq!(
            updates_before_the_message(c).await,
            [
                (user.clone(), json!("member"), json!("M")),
                (user.clone(), json!("admin"), json!("M")),
            ]
        );
    }
}

#[tokio::test]
async fn both_events_of_a_transfer_reach_members_and_both_parties() {
    let w = World::new("public", &[]).await;
    let max = local(&w.env, "max").await;
    join(&w.env, &w.chan.g, &max, "member").await;
    let mut watchers = Vec::new();
    for who in [&max, &w.alice, &w.mia] {
        watchers.push(w.watching(who).await);
    }
    w.give_mia("owner").await;
    w.marker().await;
    let expected = [
        (json!(w.alice.actor), json!("admin")),
        (json!(w.mia.actor), json!("owner")),
    ];
    for c in &mut watchers {
        let mut got: Vec<_> = updates_before_the_message(c)
            .await
            .into_iter()
            .map(|(user, role, _)| (user, role))
            .collect();
        got.sort_by_key(|(user, _)| user.to_string());
        // Each party's own connections are told directly as well as
        // through their subscription.
        got.dedup();
        assert_eq!(got, expected);
    }
}

#[tokio::test]
async fn the_affected_members_own_connections_are_told_subscribed_or_not() {
    let w = World::new("public", &[]).await;
    let mut idle = connect(&w.env, &w.mia).await;
    let mut subscribed = w.watching(&w.mia).await;
    w.rename_mia("M").await;
    for c in [&mut idle, &mut subscribed] {
        // A nickname is a membership change, so her own connections are
        // also told of her group list entry (§5.7 `groups.updated`), in no
        // set order relative to `member.updated`.
        let mut got = [c.event().await, c.event().await];
        got.sort_by_key(|e| e["type"].to_string());
        let [listed, e] = got;
        assert_eq!(listed["type"], "groups.updated", "{listed}");
        assert_valid(&schema("ws/groups-updated.json"), &listed);
        let entry = &listed["data"]["groups"][0];
        assert_eq!(entry["group"], hosted(&w.chan.g).as_str(), "{listed}");
        assert_eq!(entry["role"], "member", "{listed}");
        assert_eq!(e["type"], "member.updated", "{e}");
        assert_eq!(e["data"]["member"]["user"], json!(w.mia.actor));
        assert_eq!(e["data"]["member"]["displayNameOverride"], "M");
    }
}

#[tokio::test]
async fn a_former_member_still_reading_an_open_channel_is_told_as_an_outsider() {
    // Once out, they see what any outsider does: mia hid her memberships,
    // so nothing about her.
    let w = World::new("public", &[]).await;
    w.hide_mia().await;
    let max = local(&w.env, "max").await;
    let kim = local(&w.env, "kim").await;
    let mut clients = Vec::new();
    for who in [&max, &kim] {
        join(&w.env, &w.chan.g, who, "member").await;
        clients.push(w.watching(who).await);
    }
    let left = leave(&w.env, &max, &w.chan.g).await;
    let kicked = kick(&w.env, &w.alice, &w.chan.g, "kim").await;
    assert_eq!([left, kicked], [StatusCode::NO_CONTENT; 2]);
    w.rename_mia("M").await;
    w.marker().await;
    // Still subscribed, as outsiders: their own `groups.updated` and the
    // message, but no member change.
    for c in &mut clients {
        assert_eq!(updates_before_the_message(c).await, []);
    }
}

#[tokio::test]
async fn a_remote_non_member_subscribes_to_exactly_what_it_can_read() {
    let bob = remote("bob", "providerb.example");
    let w = World::new("public", &[&bob]).await;
    let (env, alice) = (&w.env, &w.alice);
    let mut c = connect(env, &bob).await;
    subscribe(&mut c, &w.chan.c).await;
    only_the_message_arrives(env, alice, &w.chan, &mut c).await;

    let text = |tier: &str| json!({"type": "text", "tier": tier});
    let viewed = json!({"type": "text", "tier": "public", "permissions": {"view": ["member"]}});
    let mut groups = Vec::new();
    for tier in ["discoverable", "group", "private"] {
        groups.push(id(&create_group(env, alice, group_body("G", tier)).await));
    }
    let found = create_channel(env, alice, &groups[0], text("discoverable")).await;
    subscribe(&mut c, &id(&found)).await;

    // Refused, all alike and as a missing one: a members-only channel, a
    // `view` list, and any channel of a group that is not open.
    let mut closed = Vec::new();
    for (group, body) in [
        (&w.chan.g, text("group")),
        (&w.chan.g, text("private")),
        (&w.chan.g, viewed),
        (&groups[1], text("public")),
        (&groups[2], text("public")),
    ] {
        closed.push(id(&create_channel(env, alice, group, body).await));
    }
    closed.push("chn_nope".to_owned());
    let cmd = c.command("subscribe", json!({"channels": closed})).await;
    let mut e = c.event().await;
    if e["type"] == "subscribed" {
        assert_eq!(e["data"]["channels"], json!([]), "{e}");
        e = c.event().await;
    }
    assert_eq!(e["type"], "error", "{e}");
    assert_eq!(e["correlationId"], cmd);
    assert_eq!(e["data"]["code"], "not_found", "{e}");
    assert_eq!(e["data"]["details"]["channels"], json!(closed), "{e}");
    // The granted subscription is untouched by the refusal.
    only_the_message_arrives(env, alice, &w.chan, &mut c).await;
}

#[tokio::test]
async fn an_unreadable_access_check_tells_only_the_member() {
    // Fail closed: with the database gone, not even the owner's
    // subscription gets it, and it is closed so the owner reconnects and
    // re-reads rather than miss it unaware (`ws/live.rs`); the member's own
    // connection is told and stays.
    let w = World::new("public", &[]).await;
    let mut owner = w.watching(&w.alice).await;
    let mut own = connect(&w.env, &w.mia).await;
    let member: Member = serde_json::from_value(json!({
        "user": w.mia.actor, "role": "member", "joinedAt": "2026-01-01T12:00:00Z",
    }))
    .unwrap();
    let unreachable = Groups::new(
        w.env.state.config.domain.clone(),
        Arc::new(Db::new(DbConfig::new(
            "127.0.0.1:9",
            w.env.state.config.domain.clone(),
        ))),
        w.env.clock.clone(),
    );
    let hub = &w.env.state.ws;
    let profiles = w.env.state.profiles.as_ref();
    hub.member_updated(&unreachable, profiles, &w.chan.g, &member)
        .await;
    let e = own.event().await;
    assert_eq!(e["type"], "member.updated", "{e}");
    let (code, events) = owner.closed().await;
    assert_eq!(code, 1013, "{events:?}");
    assert!(
        !events.iter().any(|e| e["type"] == "member.updated"),
        "{events:?}"
    );
    assert!(own.silent_for(Duration::from_millis(300)).await);
}
