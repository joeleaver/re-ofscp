//! Changes that commit between the reads of the publish-time access check
//! (`ws/live.rs`, "The order of the reads"; decision 0020), for both kinds
//! of channel event. The check's database sits behind a proxy that holds
//! one of its queries while the change is made through the real one, so
//! each interleaving is forced rather than raced.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use common::dms;
use common::gated::Gated;
use common::groups::{Env, Party, create_channel, create_group, env_with_remotes, group_body};
use common::groups::{id, join, local};
use common::harness::SIGNED_AT;
use common::members::{delete_row, nickname, set_role};
use common::ws::{Client, serve};
use re_ofscp_server::groups::model::{ChannelFields, GroupFields};
use re_ofscp_types::groups::Tier;
use re_ofscp_types::wire::Member;
use serde_json::json;

const QUIET: Duration = Duration::from_millis(300);
const GROUP_READ: &str = "Group.filter(";
const CHANNEL_READ: &str = "Channel.filter(";
const ROLES_READ: &str = "Membership.filter(";

/// The two kinds of channel event, which share the check.
#[derive(Debug, Clone, Copy)]
enum Event {
    Message,
    Member,
}

const EVENTS: [Event; 2] = [Event::Message, Event::Member];

/// A group owned by alice with one channel, and mia and max its members.
struct World {
    env: Env,
    alice: Party,
    mia: Party,
    max: Party,
    g: String,
    c: String,
}

impl World {
    async fn new(tier: &str) -> Self {
        let env = env_with_remotes(&[]).await;
        let alice = local(&env, "alice").await;
        let mia = local(&env, "mia").await;
        let max = local(&env, "max").await;
        let g = id(&create_group(&env, &alice, group_body("G", tier)).await);
        let channel = json!({"type": "text", "tier": tier});
        let c = id(&create_channel(&env, &alice, &g, channel).await);
        join(&env, &g, &mia, "member").await;
        join(&env, &g, &max, "member").await;
        Self {
            env,
            alice,
            mia,
            max,
            g,
            c,
        }
    }

    /// `who`, connected and subscribed to the channel.
    async fn watching(&self, who: &Party) -> Client {
        let addr = serve(self.env.app.clone()).await;
        let mut c = Client::connect(addr, "10.0.0.2").await;
        let now = SIGNED_AT.unix_timestamp();
        c.authenticate(&who.actor, &who.key_id, &who.key, now).await;
        c.command("subscribe", json!({"channels": [self.c]})).await;
        let ack = c.event().await;
        assert_eq!(ack["type"], "subscribed", "{ack}");
        assert_eq!(ack["data"]["channels"], json!([self.c]), "{ack}");
        c
    }

    /// Publish an event (about max, or a stand-in for a message), checking
    /// access through `gated`.
    fn publish(&self, gated: &Gated, event: Event) -> tokio::task::JoinHandle<()> {
        let (hub, groups) = (self.env.state.ws.clone(), gated.groups.clone());
        let profiles = self.env.state.profiles.clone();
        let (g, c, max) = (self.g.clone(), self.c.clone(), self.max.actor.clone());
        tokio::spawn(async move {
            match event {
                Event::Member => {
                    let member: Member = serde_json::from_value(json!({
                        "user": max, "role": "member", "joinedAt": "2026-01-01T12:00:00Z",
                    }))
                    .unwrap();
                    hub.member_updated(&groups, profiles.as_ref(), &g, &member)
                        .await;
                }
                Event::Message => {
                    let text = json!({"type": "message.created", "data": {"n": 1}});
                    let text: Arc<str> = text.to_string().into();
                    hub.publish_to_readers(&groups, &g, &c, "message.created", &text, None)
                        .await;
                }
            }
        })
    }

    /// Whether `c` receives the published event, whatever else it is told.
    async fn receives(&self, c: &mut Client, event: Event) -> bool {
        c.events_for(QUIET).await.iter().any(|e| self.is(e, event))
    }

    /// `who`, connected and subscribed to a channel of another group of
    /// theirs.
    async fn watching_another_group(&self, who: &Party) -> Client {
        let g = id(&create_group(&self.env, who, group_body("Other", "group")).await);
        let channel = json!({"type": "text", "tier": "group"});
        let c = id(&create_channel(&self.env, who, &g, channel).await);
        let addr = serve(self.env.app.clone()).await;
        let mut client = Client::connect(addr, "10.0.0.3").await;
        let now = SIGNED_AT.unix_timestamp();
        client
            .authenticate(&who.actor, &who.key_id, &who.key, now)
            .await;
        client
            .command("subscribe", json!({ "channels": [c] }))
            .await;
        assert_eq!(client.event().await["type"], "subscribed");
        client
    }

    /// `who`, connected and subscribed only to their direct conversation
    /// with `peer`, which `who` has just written to.
    async fn watching_a_dm(&self, who: &Party, peer: &Party) -> Client {
        dms::sent(&self.env, who, peer, "c1", "hello").await;
        let dm_id = dms::dm(who, peer);
        let addr = serve(self.env.app.clone()).await;
        let mut c = Client::connect(addr, "10.0.0.4").await;
        let now = SIGNED_AT.unix_timestamp();
        c.authenticate(&who.actor, &who.key_id, &who.key, now).await;
        c.command("subscribe", json!({ "channels": [dm_id] })).await;
        let ack = c.event().await;
        assert_eq!(ack["type"], "subscribed", "{ack}");
        c
    }

    /// `c` missed the event and was closed with `1013` for it, unaware of
    /// nothing: it was not delivered first.
    async fn missed(&self, c: &mut Client, event: Event) {
        let (code, events) = c.closed().await;
        assert_eq!(code, 1013, "{event:?}: {events:?}");
        assert!(
            !events.iter().any(|e| self.is(e, event)),
            "{event:?}: {events:?}"
        );
    }

    /// `max`, the member a `member.updated` is about, is told it directly
    /// and stays connected; for a message event he is a subscriber like any
    /// other, so he missed it.
    async fn spared_only_if_concerned(&self, max: &mut Client, event: Event) {
        match event {
            Event::Member => assert!(self.receives(max, event).await),
            Event::Message => self.missed(max, event).await,
        }
    }

    /// Whether `e` is the published event.
    fn is(&self, e: &serde_json::Value, event: Event) -> bool {
        match event {
            Event::Message => e["type"] == "message.created",
            Event::Member => {
                e["type"] == "member.updated" && e["data"]["member"]["user"] == self.max.actor
            }
        }
    }

    /// Close the channel to all but the owner, through the store alone so
    /// that no follower holds the subscriptions.
    async fn close_channel_in_store(&self) {
        let store = &self.env.state.groups.store;
        let before = store.channel(&self.g, &self.c).await.unwrap().unwrap();
        let mut fields = ChannelFields {
            tier: before.tier,
            doc: before.doc.clone(),
            call_limit: before.call_limit,
        };
        let view = [("view".to_owned(), vec!["owner".to_owned()])];
        fields.doc.permissions = Some(view.into());
        let now = SIGNED_AT.unix_timestamp();
        let written = store.update_channel(&before, &fields, now).await.unwrap();
        assert!(written.is_some());
    }

    /// Make the group private, likewise.
    async fn close_group_in_store(&self) {
        let store = &self.env.state.groups.store;
        let before = store.group(&self.g).await.unwrap().unwrap();
        let fields = GroupFields {
            name: before.name.clone(),
            avatar: before.avatar.clone(),
            tier: Tier::Private,
            join_policy: before.join_policy,
            doc: before.doc.clone(),
        };
        let now = SIGNED_AT.unix_timestamp();
        let written = store.update_group(&before, &fields, now).await.unwrap();
        assert!(written.is_some());
    }

    async fn give_mia(&self, by: &Party, role: &str) {
        let (s, m) = set_role(&self.env, by, &self.g, "mia", role).await;
        assert_eq!(s, StatusCode::OK, "{m}");
    }
}

#[tokio::test]
async fn a_new_owner_misses_nothing_when_handed_the_group_between_the_reads() {
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut gated = Gated::new(&w.env, ROLES_READ).await;
        let publishing = w.publish(&gated, event);
        let roles = gated.held().await;
        // Commits, and deletes mia's row: the group the check read has
        // alice for its owner, and the roles it is about to read lack mia.
        w.give_mia(&w.alice, "owner").await;
        drop(roles);
        // It checks again, where the owner needs no role.
        publishing.await.unwrap();
        assert!(w.receives(&mut mia, event).await, "{event:?}");
    }
}

#[tokio::test]
async fn a_removal_before_the_roles_are_read_is_seen() {
    // Removed while the group is being read, through the store alone so
    // that no follower holds the subscription: reading the roles first
    // would have found mia's.
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut alice = w.watching(&w.alice).await;
        let mut gated = Gated::new(&w.env, GROUP_READ).await;
        let publishing = w.publish(&gated, event);
        let group = gated.held().await;
        delete_row(&w.env, &w.g, &w.mia.id()).await;
        drop(group);
        // After the roles, which lack mia's, the group is read again: unchanged.
        drop(gated.held().await);
        publishing.await.unwrap();
        assert!(w.receives(&mut alice, event).await, "{event:?}");
        assert!(!w.receives(&mut mia, event).await, "{event:?}");
    }
}

#[tokio::test]
async fn a_member_removed_after_a_transfer_is_not_told_on_the_retry() {
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut max = w.watching(&w.max).await;
        let mut gated = Gated::new(&w.env, ROLES_READ).await;
        let publishing = w.publish(&gated, event);
        let roles = gated.held().await;
        w.give_mia(&w.alice, "owner").await;
        drop(roles);
        // The first check found max's role; only the last one counts.
        let roles = gated.held().await;
        delete_row(&w.env, &w.g, &w.max.id()).await;
        drop(roles);
        // The roles read now lack max's; the group and channels are unchanged.
        publishing.await.unwrap();
        assert!(w.receives(&mut mia, event).await, "{event:?}");
        let Event::Message = event else {
            // Told directly as the member concerned, so at most that once.
            let told = max.events_for(QUIET).await;
            let about_max = |e: &&serde_json::Value| {
                e["type"] == "member.updated" && e["data"]["member"]["user"] == w.max.actor
            };
            assert_eq!(told.iter().filter(about_max).count(), 1, "{told:?}");
            continue;
        };
        assert!(!w.receives(&mut max, event).await, "{event:?}");
    }
}

/// The channel is closed to members after it was read, through the store
/// alone: the roles, read next, would still admit mia.
#[tokio::test]
async fn a_channel_closed_before_the_roles_are_read_is_seen() {
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut alice = w.watching(&w.alice).await;
        let mut gated = Gated::new(&w.env, ROLES_READ).await;
        let publishing = w.publish(&gated, event);
        let roles = gated.held().await;
        w.close_channel_in_store().await;
        gated.hold(None);
        drop(roles);
        publishing.await.unwrap();
        assert!(w.receives(&mut alice, event).await, "{event:?}");
        assert!(!w.receives(&mut mia, event).await, "{event:?}");
    }
}

/// The same for a group made private after it was read: an outsider of its
/// open channel is told of no message.
#[tokio::test]
async fn a_group_closed_after_it_was_read_is_seen() {
    let w = World::new("public").await;
    let otto = local(&w.env, "otto").await;
    let mut outsider = w.watching(&otto).await;
    let mut alice = w.watching(&w.alice).await;
    let mut gated = Gated::new(&w.env, CHANNEL_READ).await;
    let publishing = w.publish(&gated, Event::Message);
    let channel = gated.held().await;
    w.close_group_in_store().await;
    gated.hold(None);
    drop(channel);
    publishing.await.unwrap();
    assert!(w.receives(&mut alice, Event::Message).await);
    assert!(!w.receives(&mut outsider, Event::Message).await);
}

/// A group that settles before the last check loses no event.
#[tokio::test]
async fn a_group_edited_four_times_in_a_row_loses_no_event() {
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut gated = Gated::new(&w.env, ROLES_READ).await;
        let publishing = w.publish(&gated, event);
        for name in ["A", "B", "C", "D"] {
            let roles = gated.held().await;
            let body = json!({ "displayNameOverride": name });
            let (s, m) = nickname(&w.env, &w.alice, &w.g, "alice", body).await;
            assert_eq!(s, StatusCode::OK, "{m}");
            drop(roles);
        }
        drop(gated.held().await);
        publishing.await.unwrap();
        assert!(w.receives(&mut mia, event).await, "{event:?}");
    }
}

#[tokio::test]
async fn a_group_that_keeps_changing_is_checked_five_times_then_closes_its_subscribers() {
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut max = w.watching(&w.max).await;
        let mut gated = Gated::new(&w.env, ROLES_READ).await;
        let publishing = w.publish(&gated, event);
        let mut released = Instant::now();
        for (name, pause) in [("A", 0), ("B", 5), ("C", 10), ("D", 20), ("E", 40)] {
            let roles = gated.held().await;
            let paused = released.elapsed();
            assert!(paused >= Duration::from_millis(pause), "{name}: {paused:?}");
            // The owner's nickname moves the group's revision.
            let body = json!({ "displayNameOverride": name });
            let (s, m) = nickname(&w.env, &w.alice, &w.g, "alice", body).await;
            assert_eq!(s, StatusCode::OK, "{m}");
            released = Instant::now();
            drop(roles);
        }
        publishing.await.unwrap();
        assert!(gated.none_held(), "no sixth check");
        w.missed(&mut mia, event).await;
        w.spared_only_if_concerned(&mut max, event).await;
    }
}

/// A read of the check that fails decides nothing either: the event goes
/// to no subscriber, and those of the group's channels are closed so they
/// reconnect and re-read rather than miss it unaware. A subscriber of
/// another group's channel is left alone.
#[tokio::test]
async fn a_failed_check_closes_the_channels_subscribers_and_no_others() {
    for event in EVENTS {
        let w = World::new("group").await;
        let mut mia = w.watching(&w.mia).await;
        let mut max = w.watching(&w.max).await;
        let mut elsewhere = w.watching_another_group(&w.alice).await;
        let mut gated = Gated::new(&w.env, ROLES_READ).await;
        let publishing = w.publish(&gated, event);
        // A read is tried twice (`Db`); both fail.
        gated.held().await.cut();
        gated.held().await.cut();
        gated.hold(None);
        publishing.await.unwrap();
        w.missed(&mut mia, event).await;
        w.spared_only_if_concerned(&mut max, event).await;
        assert!(elsewhere.silent_for(QUIET).await, "{event:?}");
    }
}

/// When even the group's channels cannot be listed, which subscriptions a
/// `member.updated` concerned is unknown, so every channel subscription
/// that takes it is closed, except the member's own, who is told directly.
/// A connection subscribed only to a direct conversation is left alone: no
/// group event is published on one, so it can miss none.
#[tokio::test]
async fn a_member_event_whose_channels_cannot_be_listed_closes_every_subscriber() {
    let w = World::new("group").await;
    let mut mia = w.watching(&w.mia).await;
    let mut max = w.watching(&w.max).await;
    let mut elsewhere = w.watching_another_group(&w.alice).await;
    let mut dm_only = w.watching_a_dm(&w.alice, &w.mia).await;
    let mut gated = Gated::new(&w.env, CHANNEL_READ).await;
    let publishing = w.publish(&gated, Event::Member);
    // The check's first read, then the listing of the group's channels,
    // each tried twice (`Db`); all fail.
    for _ in 0..4 {
        gated.held().await.cut();
    }
    gated.hold(None);
    publishing.await.unwrap();
    w.missed(&mut mia, Event::Member).await;
    w.missed(&mut elsewhere, Event::Member).await;
    w.spared_only_if_concerned(&mut max, Event::Member).await;
    assert!(dm_only.silent_for(QUIET).await, "a DM subscriber kept");
}

/// The same never-settling group, read for a caller that cannot treat it
/// as "nobody can read" (the call fan-out, decision 0028 *Audience*):
/// after five checks the readers are reported unknown, not empty.
#[tokio::test]
async fn a_group_that_keeps_changing_reports_its_readers_unknown() {
    let w = World::new("group").await;
    let _mia = w.watching(&w.mia).await;
    let mut gated = Gated::new(&w.env, ROLES_READ).await;
    let (hub, groups) = (w.env.state.ws.clone(), gated.groups.clone());
    let (g, c) = (w.g.clone(), w.c.clone());
    let reading = tokio::spawn(async move { hub.channel_readers(&groups, &g, &c).await });
    for name in ["A", "B", "C", "D", "E"] {
        let roles = gated.held().await;
        let body = json!({ "displayNameOverride": name });
        let (s, m) = nickname(&w.env, &w.alice, &w.g, "alice", body).await;
        assert_eq!(s, StatusCode::OK, "{m}");
        drop(roles);
    }
    let readers = reading.await.unwrap().unwrap();
    assert!(gated.none_held(), "no sixth check");
    assert_eq!(readers, None, "unknown, not nobody");
}

/// An event's id is unique within a connection (§7.1), also for a member
/// who is told of themselves and watches several channels.
#[tokio::test]
async fn every_member_event_a_connection_gets_has_its_own_id() {
    let w = World::new("group").await;
    let mut max = w.watching(&w.max).await;
    let channel = json!({"type": "text", "tier": "group"});
    let second = id(&create_channel(&w.env, &w.alice, &w.g, channel).await);
    max.command("subscribe", json!({ "channels": [second] }))
        .await;
    assert_eq!(max.event().await["type"], "subscribed");
    let body = json!({ "displayNameOverride": "M" });
    let (s, m) = nickname(&w.env, &w.alice, &w.g, "max", body).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    let told = max.events_for(QUIET).await;
    let ids: Vec<&serde_json::Value> = told
        .iter()
        .filter(|e| e["type"] == "member.updated")
        .map(|e| &e["id"])
        .collect();
    assert_eq!(ids.len(), 3, "{told:?}");
    let distinct: std::collections::HashSet<String> = ids.iter().map(|i| i.to_string()).collect();
    assert_eq!(distinct.len(), ids.len(), "{told:?}");
}
