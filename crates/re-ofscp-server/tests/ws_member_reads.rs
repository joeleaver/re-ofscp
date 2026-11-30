//! Changes that commit between the reads of the publish-time access check
//! (`ws/live.rs`, "The order of the reads"; decision 0020), for both kinds
//! of channel event. The check's database sits behind a proxy that holds
//! one of its queries while the change is made through the real one, so
//! each interleaving is forced rather than raced.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::groups::{Env, Party, create_channel, create_group, env_with_remotes, group_body};
use common::groups::{id, join, local};
use common::harness::SIGNED_AT;
use common::members::{nickname, set_role};
use common::ws::{Client, serve};
use re_ofscp_server::db::{Db, DbConfig};
use re_ofscp_server::groups::Groups;
use re_ofscp_types::wire::Member;
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

const QUIET: Duration = Duration::from_millis(300);
const GROUP_READ: &str = "Group.filter(";
const ROLES_READ: &str = "Membership.filter(";

/// The provider's groups, read through a proxy that holds every query
/// containing a given text until it is released.
struct Gated {
    groups: Arc<Groups>,
    held: mpsc::UnboundedReceiver<oneshot::Sender<()>>,
}

impl Gated {
    async fn new(env: &Env, needle: &'static str) -> Self {
        let upstream = env.state.config.rhypedb_addr.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (tx, held) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let server = TcpStream::connect(&upstream).await.unwrap();
                tokio::spawn(forward(client, server, needle, tx.clone()));
            }
        });
        let groups = Arc::new(Groups::new(
            env.state.config.domain.clone(),
            Arc::new(Db::new(DbConfig::new(addr))),
            env.clock.clone(),
        ));
        Self { groups, held }
    }

    /// The next held query: send on (or drop) the result to release it.
    async fn held(&mut self) -> oneshot::Sender<()> {
        tokio::time::timeout(Duration::from_secs(10), self.held.recv())
            .await
            .expect("the check never ran the query")
            .unwrap()
    }
}

/// Copy both ways, holding what the client sends when it has `needle`.
async fn forward(
    client: TcpStream,
    server: TcpStream,
    needle: &'static str,
    held: mpsc::UnboundedSender<oneshot::Sender<()>>,
) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
    });
    let mut buf = vec![0; 64 * 1024];
    while let Ok(n @ 1..) = client_read.read(&mut buf).await {
        if String::from_utf8_lossy(&buf[..n]).contains(needle) {
            let (release, released) = oneshot::channel();
            if held.send(release).is_ok() {
                let _ = released.await;
            }
        }
        if server_write.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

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
        let (g, c, max) = (self.g.clone(), self.c.clone(), self.max.actor.clone());
        tokio::spawn(async move {
            match event {
                Event::Member => {
                    let member: Member = serde_json::from_value(json!({
                        "user": max, "role": "member", "joinedAt": "2026-01-01T12:00:00Z",
                    }))
                    .unwrap();
                    hub.member_updated(&groups, &g, &member).await;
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
        c.events_for(QUIET).await.iter().any(|e| match event {
            Event::Message => e["type"] == "message.created",
            Event::Member => {
                e["type"] == "member.updated" && e["data"]["member"]["user"] == self.max.actor
            }
        })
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
        let store = &w.env.state.groups.store;
        store.remove_member(&w.g, &w.mia.id()).await.unwrap();
        drop(group);
        // Mia has no role, so the group is read again, and is unchanged.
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
        let store = &w.env.state.groups.store;
        store.remove_member(&w.g, &w.max.id()).await.unwrap();
        drop(roles);
        // Max has no role now: the group is read again, and is unchanged.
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

#[tokio::test]
async fn a_group_that_keeps_changing_is_checked_three_times_then_delivered() {
    let w = World::new("public").await;
    let otto = local(&w.env, "otto").await;
    let mut outsider = w.watching(&otto).await;
    let mut mia = w.watching(&w.mia).await;
    let mut gated = Gated::new(&w.env, ROLES_READ).await;
    let publishing = w.publish(&gated, Event::Member);
    for name in ["A", "B", "C"] {
        let roles = gated.held().await;
        // The owner's nickname moves the group's revision.
        let body = json!({ "displayNameOverride": name });
        let (s, m) = nickname(&w.env, &w.alice, &w.g, "alice", body).await;
        assert_eq!(s, StatusCode::OK, "{m}");
        drop(roles);
    }
    publishing.await.unwrap();
    assert!(gated.held.try_recv().is_err(), "no fourth check");
    assert!(w.receives(&mut mia, Event::Member).await);
    assert_eq!(
        outsider.events_for(QUIET).await,
        [] as [serde_json::Value; 0]
    );
}
