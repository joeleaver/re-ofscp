//! A provider that hosts direct calls (§9.7), with local users, a remote
//! caller and a short ring, for tests/calls_direct*.rs.

use std::time::Duration;

use axum::http::StatusCode;
use re_ofscp_server::ws::WsConfig;
use serde_json::{Value, json};

use super::accounts::{EnvOptions, env_with};
use super::calls::GRACE;
use super::cloudflare::{KEY_ID, TOKEN};
use super::dms::{dm, settings};
use super::groups::{Env, Party, call, local, remote};
use super::harness::SIGNED_AT;
use super::ws::{Client, fast_config, serve};
use super::{assert_valid, schema};
use re_ofscp_server::outbound::service::ServiceClient;
use re_ofscp_server::signing::StaticKeys;

/// How long a direct call rings here (`AppStateBuilder::call_ring`): long
/// enough to answer, short enough to wait out.
pub const RING: Duration = Duration::from_millis(800);

/// Alice is rung; bob and eve are local; carol is on another provider.
pub struct Direct {
    /// The provider.
    pub env: Env,
    /// Where it serves.
    pub addr: std::net::SocketAddr,
    /// The callee: takes DMs from any authenticated actor, so anyone not
    /// blocked may ring her.
    pub alice: Party,
    /// A local caller.
    pub bob: Party,
    /// A local user who is no party to anything.
    pub eve: Party,
    /// A caller on `b.example`, who connects here directly (§9.1).
    pub carol: Party,
}

impl Direct {
    /// The provider, with alice taking DMs from everyone authenticated.
    pub async fn new() -> Self {
        Self::build(EnvOptions {
            calls: true,
            ..EnvOptions::default()
        })
        .await
    }

    /// The provider, minting `iceServers` through `client`, a stand-in for
    /// Cloudflare's API (`common::cloudflare`), so a test can count mints.
    pub async fn minting(client: ServiceClient) -> Self {
        let vars = vec![
            ("CALLS_ENABLED", "true".to_owned()),
            ("CALLS_TURN_CLOUDFLARE_KEY_ID", KEY_ID.to_owned()),
            ("CALLS_TURN_CLOUDFLARE_API_TOKEN", TOKEN.to_owned()),
        ];
        Self::build(EnvOptions {
            vars,
            cloudflare_client: Some(client),
            ..EnvOptions::default()
        })
        .await
    }

    /// The provider built with `opts`, ringing for `opts.call_ring` or
    /// [`RING`].
    pub async fn build(opts: EnvOptions) -> Self {
        let carol = remote("carol", "b.example");
        let keys = StaticKeys::default().with(carol.id(), &carol.key_id, carol.key.verifying_key());
        let mut ws: WsConfig = fast_config();
        ws.limits.outbound_queue = WsConfig::default().limits.outbound_queue;
        let env = env_with(EnvOptions {
            remote: Some(keys),
            call_grace: Some(GRACE),
            call_ring: opts.call_ring.or(Some(RING)),
            ws_config: Some(ws),
            ..opts
        })
        .await;
        let alice = local(&env, "alice").await;
        let bob = local(&env, "bob").await;
        let eve = local(&env, "eve").await;
        settings(&env, &alice, "authenticated", "requests").await;
        let addr = serve(env.app.clone()).await;
        Self {
            env,
            addr,
            alice,
            bob,
            eve,
            carol,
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

    /// `caller` rings `callee` from `client` (`to` named, a video call):
    /// the `call.joined` acknowledgement, validated.
    pub async fn ring(&self, client: &mut Client, caller: &Party, callee: &Party) -> Value {
        let data = json!({"dmId": dm(caller, callee), "to": callee.actor, "video": true});
        let id = client.command("call.join", data).await;
        let ack = client.next_of("call.joined").await;
        assert_eq!(ack["correlationId"], id, "{ack}");
        assert_valid(&schema("ws/call-joined.json"), &ack);
        ack
    }

    /// `GET /api/dms/{dmId}/call` as `by` (unsigned when `None`).
    pub async fn snapshot(&self, by: Option<&Party>, dm_id: &str) -> (StatusCode, Value) {
        let path = format!("/api/dms/{dm_id}/call");
        let got = call(&self.env, by, "GET", &path, None).await;
        if got.0 == StatusCode::OK {
            assert_valid(&schema("call-snapshot-response.json"), &got.1);
        }
        got
    }
}

/// The next `call.ring`, validated; the call it carries.
pub async fn rung(client: &mut Client) -> Value {
    let e = client.next_of("call.ring").await;
    assert_valid(&schema("ws/call-ring.json"), &e);
    e["data"]["call"].clone()
}

/// The next `call.ended`, validated.
pub async fn ended(client: &mut Client) -> Value {
    let e = client.next_of("call.ended").await;
    assert_valid(&schema("ws/call-ended.json"), &e);
    e
}

/// The text of `v`.
pub fn text(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}
