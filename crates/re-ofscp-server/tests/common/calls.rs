//! A provider that hosts calls (§9), with a group, a `call` channel and
//! connected parties, for the calls integration tests.

use std::time::Duration;

use axum::http::StatusCode;
use re_ofscp_server::outbound::service::ServiceClient;
use re_ofscp_server::ws::WsConfig;
use serde_json::{Value, json};

use super::accounts::{COTURN_SECRET, COTURN_URLS, EnvOptions, NOW, env_with};
use super::groups::{Env, Party, call, create_channel, create_group, group_body, id, join, local};
use super::harness::{SIGNED_AT, send, signed};
use super::ws::{Client, fast_config, serve};
use super::{SCHEMA_ID_BASE, assert_valid, schema, schema_value};

/// The suspend grace the tests run with: long enough for a resume, short
/// enough to wait out.
pub const GRACE: Duration = Duration::from_millis(600);

/// How long to wait to be sure nothing more arrives.
pub const QUIET: Duration = Duration::from_millis(300);

/// A `group`-tier group owned by alice, with mia and max members, eve an
/// outsider, and a `call` channel.
pub struct World {
    /// The provider.
    pub env: Env,
    /// Where it serves.
    pub addr: std::net::SocketAddr,
    /// The group's owner.
    pub alice: Party,
    /// A member.
    pub mia: Party,
    /// A member.
    pub max: Party,
    /// Not a member.
    pub eve: Party,
    /// The group.
    pub g: String,
    /// The `call` channel.
    pub c: String,
}

impl World {
    /// A world whose provider hosts calls.
    pub async fn new() -> Self {
        Self::with(true).await
    }

    /// A world whose provider hosts calls only if `calls`, with coturn as
    /// its ICE provider.
    pub async fn with(calls: bool) -> Self {
        Self::build(
            EnvOptions {
                calls,
                ..EnvOptions::default()
            },
            calls,
        )
        .await
    }

    /// A world whose channel calls are `sfu`: the forwarding unit runs on a
    /// fresh loopback UDP port (`AppStateBuilder::sfu_topology`).
    pub async fn sfu() -> Self {
        Self::build(
            EnvOptions {
                calls: true,
                sfu: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
                ..EnvOptions::default()
            },
            true,
        )
        .await
    }

    /// A world whose provider hosts calls (coturn) with `vars` set too.
    pub async fn with_vars(vars: Vec<(&'static str, String)>) -> Self {
        Self::build(
            EnvOptions {
                calls: true,
                vars,
                ..EnvOptions::default()
            },
            true,
        )
        .await
    }

    /// [`World::sfu`] with `vars` set too (the SFU switch, its address,
    /// budget or ceiling). The forwarding unit binds a fresh loopback port
    /// whatever they say.
    pub async fn sfu_with(vars: Vec<(&'static str, String)>) -> Self {
        Self::build(
            EnvOptions {
                calls: true,
                vars,
                sfu: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
                ..EnvOptions::default()
            },
            true,
        )
        .await
    }

    /// A world whose provider has an ICE provider (coturn) but calls are
    /// not switched on (`CALLS_ENABLED` unset), so it hosts none (0028,
    /// *Capability gate*).
    pub async fn ice_without_switch() -> Self {
        let vars = vec![
            ("CALLS_TURN_COTURN_SECRET", COTURN_SECRET.to_owned()),
            ("CALLS_TURN_COTURN_URLS", COTURN_URLS.to_owned()),
        ];
        Self::build(
            EnvOptions {
                vars,
                ..EnvOptions::default()
            },
            false,
        )
        .await
    }

    /// A world whose provider hosts calls with Cloudflare as its ICE
    /// provider, reached through `client` (a local stand-in).
    pub async fn cloudflare(key_id: &str, api_token: &str, client: ServiceClient) -> Self {
        let vars = vec![
            ("CALLS_ENABLED", "true".to_owned()),
            ("CALLS_TURN_CLOUDFLARE_KEY_ID", key_id.to_owned()),
            ("CALLS_TURN_CLOUDFLARE_API_TOKEN", api_token.to_owned()),
        ];
        Self::build(
            EnvOptions {
                vars,
                cloudflare_client: Some(client),
                ..EnvOptions::default()
            },
            true,
        )
        .await
    }

    /// A world from `opts`, whose provider hosts calls if `calls`.
    async fn build(opts: EnvOptions, calls: bool) -> Self {
        // The production outbound queue, so a peer's full signal burst
        // (§9.9) fits while the test is not reading.
        let mut ws = fast_config();
        ws.limits.outbound_queue = WsConfig::default().limits.outbound_queue;
        let env = env_with(EnvOptions {
            call_grace: Some(GRACE),
            ws_config: Some(ws),
            ..opts
        })
        .await;
        let alice = local(&env, "alice").await;
        let mia = local(&env, "mia").await;
        let max = local(&env, "max").await;
        let eve = local(&env, "eve").await;
        let g = id(&create_group(&env, &alice, group_body("G", "group")).await);
        join(&env, &g, &mia, "member").await;
        join(&env, &g, &max, "member").await;
        let c = if calls {
            id(&create_channel(&env, &alice, &g, json!({"type": "call", "name": "voice"})).await)
        } else {
            String::new()
        };
        let addr = serve(env.app.clone()).await;
        Self {
            env,
            addr,
            alice,
            mia,
            max,
            eve,
            g,
            c,
        }
    }

    /// `who`, connected and authenticated from `ip`.
    pub async fn connect(&self, who: &Party, ip: &str) -> Client {
        let mut c = Client::connect(self.addr, ip).await;
        c.authenticate(
            &who.actor,
            &who.key_id,
            &who.key,
            SIGNED_AT.unix_timestamp(),
        )
        .await;
        c
    }

    /// `who`, connected and subscribed to the call channel.
    pub async fn watching(&self, who: &Party, ip: &str) -> Client {
        self.watching_channel(who, ip, &self.c).await
    }

    /// `who`, connected and subscribed to `channel` of the group.
    pub async fn watching_channel(&self, who: &Party, ip: &str, channel: &str) -> Client {
        let mut c = self.connect(who, ip).await;
        let id = c.command("subscribe", json!({"channels": [channel]})).await;
        let ack = c.next_of("subscribed").await;
        assert_eq!(ack["correlationId"], id, "{ack}");
        c
    }

    /// alice, mia and max in the call, each heard by the others; their
    /// connections.
    pub async fn full_call(&self) -> (Client, Client, Client) {
        let mut alice = self.connect(&self.alice, "10.2.0.1").await;
        let mut mia = self.connect(&self.mia, "10.2.0.2").await;
        let mut max = self.connect(&self.max, "10.2.0.3").await;
        self.join_call(&mut alice, json!({})).await;
        self.join_call(&mut mia, json!({})).await;
        participant_event(&mut alice).await;
        self.join_call(&mut max, json!({})).await;
        participant_event(&mut alice).await;
        participant_event(&mut mia).await;
        (alice, mia, max)
    }

    /// Wait until call `call_id` has exactly `bound` participations bound to
    /// a connection: a dropped connection's suspension is announced to
    /// nobody (§9.3), so this is how a test knows it happened.
    pub async fn until_bound(&self, call_id: &str, bound: usize) {
        let hub = self.env.state.calls.as_ref().expect("calls are hosted");
        let call_id = ofscp_core::LocalId::new(call_id).unwrap();
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while hub.book().lock().bound_conns(&call_id).len() != bound {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        waited.await.expect("the call never had that many bound");
    }

    /// A new local account `handle`, a member of the group with `role`.
    pub async fn member(&self, handle: &str, role: &str) -> Party {
        let who = local(&self.env, handle).await;
        join(&self.env, &self.g, &who, role).await;
        who
    }

    /// Another `call` channel of the group, named `name`; its id.
    pub async fn call_channel(&self, name: &str) -> String {
        let body = json!({"type": "call", "name": name});
        id(&create_channel(&self.env, &self.alice, &self.g, body).await)
    }

    /// The `call.join` data for `channel` of the group.
    pub fn join_data_for(&self, channel: &str) -> Value {
        json!({"groupId": self.g, "channelId": channel, "muted": false})
    }

    /// The participant route of the call channel for `who`, with `rest`
    /// appended.
    pub fn participant_path(&self, who: &Party, rest: &str) -> String {
        self.path(&format!("/call/participants/{}{rest}", who.actor))
    }

    /// The `call.join` data for this world's channel, with `extra` fields.
    pub fn join_data(&self, extra: Value) -> Value {
        let mut data = json!({"groupId": self.g, "channelId": self.c, "muted": false});
        if let (Some(d), Some(e)) = (data.as_object_mut(), extra.as_object()) {
            d.extend(e.clone());
        }
        data
    }

    /// Join the call from `client`; the `call.joined` ack, validated.
    pub async fn join_call(&self, client: &mut Client, extra: Value) -> Value {
        let id = client.command("call.join", self.join_data(extra)).await;
        let ack = client.next_of("call.joined").await;
        assert_eq!(ack["correlationId"], id, "{ack}");
        assert_valid(&schema("ws/call-joined.json"), &ack);
        ack
    }

    /// The call channel's path, with `rest` appended.
    pub fn path(&self, rest: &str) -> String {
        format!("/api/groups/{}/channels/{}{rest}", self.g, self.c)
    }

    /// `GET …/call` as `by`; the snapshot, validated.
    pub async fn snapshot(&self, by: &Party) -> Value {
        let (s, body) = call(&self.env, Some(by), "GET", &self.path("/call"), None).await;
        assert_eq!(s, StatusCode::OK, "{body}");
        assert_valid(&schema("call-snapshot-response.json"), &body);
        body
    }
}

/// The next error answering the command `id`, validated against the spec.
pub async fn error_for(client: &mut Client, id: &str) -> Value {
    let e = client.next_of("error").await;
    assert_valid(&schema("ws/error.json"), &e);
    assert_eq!(e["correlationId"], id, "{e}");
    e
}

/// The next `call.participant` event, validated against the spec.
pub async fn participant_event(client: &mut Client) -> Value {
    let e = client.next_of("call.participant").await;
    assert_valid(&schema("ws/call-participant.json"), &e);
    e
}

/// An ICE `call.signal` to `to` in `call`.
pub fn ice_signal(call: &str, to: &str) -> Value {
    json!({
        "call": call,
        "to": to,
        "kind": "ice",
        "candidate": {"candidate": "candidate:1 1 udp 2122260223 192.0.2.7 54400 typ host",
                      "sdpMid": "0", "sdpMLineIndex": 0},
    })
}

/// The `code` of the WebSocket error frame answering `id`, which must
/// also validate against the spec.
pub async fn refusal_code(client: &mut Client, id: &str) -> String {
    let e = error_for(client, id).await;
    e["data"]["code"].as_str().unwrap().to_owned()
}

/// A validator for `defs/calls.json#/$defs/<name>`.
pub fn call_def(name: &str) -> jsonschema::Validator {
    schema_value(json!({
        "$id": format!("{SCHEMA_ID_BASE}call-def-{name}.json"),
        "$ref": format!("./defs/calls.json#/$defs/{name}"),
    }))
}

/// A problem+json refusal with `status` (§2.6), validated.
pub fn refused(s: StatusCode, body: &Value, status: StatusCode) {
    assert_eq!(s, status, "{body}");
    assert_valid(&schema("problem-details.json"), body);
    assert_eq!(body["status"], status.as_u16());
}

/// `method path` signed by `who`, with exactly `body` as its text (which
/// need not be JSON): the status and the JSON answer.
pub async fn send_text(
    env: &Env,
    who: &Party,
    method: &str,
    path: &str,
    body: &str,
) -> (StatusCode, Value) {
    let req = signed(&who.key, &who.actor, &who.key_id, method, path, body, NOW);
    let (s, j, _, _) = send(&env.app, req).await;
    (s, j)
}
