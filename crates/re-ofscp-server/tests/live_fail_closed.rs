//! Live delivery when the access read fails, end to end (security
//! requirement 5; decisions 0017 *Access at publish* and 0028
//! *Audience*). A provider runs with its database behind a proxy that
//! fails the subscribers' role lookup of the publish-time check, so who
//! may read the channel is unknown (`Access::Unknown` in the call fan-out,
//! `None` in `ws/live.rs`). A real message post and a real call join then
//! reach no subscriber, and every subscriber they would have reached is
//! closed with `1013` (reconnect and re-read), never left to miss the event
//! unaware.

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::calls::World;
use common::gated::Gated;
use common::groups::{Party, create_channel, id};
use common::harness::{SIGNED_AT, send};
use common::messages::{request, text};
use common::ws::{Client, serve};
use serde_json::{Value, json};

/// The subscribers' role lookup of the publish-time check
/// (`Groups::roles_of`).
const ROLES_READ: &str = "Membership.filter(";

/// A calls world, and a second provider over its database that reaches it
/// through `gated` (holding nothing yet).
struct Scene {
    w: World,
    gated: Gated,
    app: Router,
    addr: std::net::SocketAddr,
}

impl Scene {
    async fn new() -> Self {
        let w = World::new().await;
        let gated = Gated::new(&w.env, ROLES_READ).await;
        gated.hold(None);
        let (_state, app) = gated.provider(&w.env).await;
        let addr = serve(app.clone()).await;
        Self {
            w,
            gated,
            app,
            addr,
        }
    }

    /// `who`, connected to the gated provider from `ip`.
    async fn connect(&self, who: &Party, ip: &str) -> Client {
        let mut c = Client::connect(self.addr, ip).await;
        let now = SIGNED_AT.unix_timestamp();
        c.authenticate(&who.actor, &who.key_id, &who.key, now).await;
        c
    }

    /// `who`, connected to the gated provider and subscribed to `channel`.
    async fn watching(&self, who: &Party, ip: &str, channel: &str) -> Client {
        let mut c = self.connect(who, ip).await;
        let id = c.command("subscribe", json!({"channels": [channel]})).await;
        let ack = c.next_of("subscribed").await;
        assert_eq!(ack["correlationId"], id, "{ack}");
        c
    }

    /// Fail the next role lookup naming both mia and max (the check of
    /// their subscriptions) each time it is tried (twice: `Db` tries a read
    /// again once), letting every other held query through; then hold
    /// nothing more.
    async fn fail_the_subscribers_check(&mut self) {
        let (mia, max) = (self.w.mia.actor.clone(), self.w.max.actor.clone());
        let mut cut = 0;
        while cut < 2 {
            let held = self.gated.held().await;
            if held.text().contains(&mia) && held.text().contains(&max) {
                held.cut();
                cut += 1;
            }
        }
        self.gated.hold(None);
    }

    /// `c` was closed with `1013` without first being told anything
    /// `told` says is the event.
    async fn missed(c: &mut Client, told: impl Fn(&Value) -> bool) {
        let (code, events) = c.closed().await;
        assert_eq!(code, 1013, "{events:?}");
        assert!(!events.iter().any(told), "delivered: {events:?}");
    }
}

/// A message posted while its channel's readers cannot be read goes to no
/// subscriber, and each is closed with `1013` (`ws/live.rs`).
#[tokio::test]
async fn a_message_whose_readers_cannot_be_read_closes_its_subscribers() {
    let mut s = Scene::new().await;
    let body = json!({"type": "text", "tier": "group"});
    let c = id(&create_channel(&s.w.env, &s.w.alice, &s.w.g, body).await);
    let mut mia = s.watching(&s.w.mia, "10.7.0.2", &c).await;
    let mut max = s.watching(&s.w.max, "10.7.0.3", &c).await;

    s.gated.hold(Some(ROLES_READ));
    let path = format!("/api/groups/{}/channels/{c}/messages", s.w.g);
    let post = text("hello").to_string();
    let req = request(&s.w.env, Some(&s.w.alice), "POST", &path, post);
    let app = s.app.clone();
    let posting = tokio::spawn(async move { send(&app, req).await });
    s.fail_the_subscribers_check().await;
    let (status, message, _, _) = posting.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{message}");

    let created = |e: &Value| e["type"] == "message.created";
    Scene::missed(&mut mia, created).await;
    Scene::missed(&mut max, created).await;
}

/// A call event whose channel's readers cannot be read goes to no
/// subscriber either, and each is closed with `1013` (the fan-out's
/// `Access::Unknown`); the joiner, a participant, has its answer.
#[tokio::test]
async fn a_call_event_whose_readers_cannot_be_read_closes_its_subscribers() {
    let mut s = Scene::new().await;
    let c = s.w.c.clone();
    let mut mia = s.watching(&s.w.mia, "10.7.1.2", &c).await;
    let mut max = s.watching(&s.w.max, "10.7.1.3", &c).await;
    let mut alice = s.connect(&s.w.alice, "10.7.1.1").await;

    s.gated.hold(Some(ROLES_READ));
    let id = alice.command("call.join", s.w.join_data(json!({}))).await;
    s.fail_the_subscribers_check().await;
    let ack = alice.next_of("call.joined").await;
    assert_eq!(ack["correlationId"], id, "{ack}");

    let a_call_event = |e: &Value| e["type"].as_str().is_some_and(|t| t.starts_with("call."));
    Scene::missed(&mut mia, a_call_event).await;
    Scene::missed(&mut max, a_call_event).await;
}
