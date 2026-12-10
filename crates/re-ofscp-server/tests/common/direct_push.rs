//! A provider that hosts direct calls (§9.7) and offers Web Push (§10.3),
//! with a push service to send to, for tests/calls_direct_push*.rs.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use re_ofscp_server::push::Pace;
use re_ofscp_server::push::queue::Limits;
use serde_json::{Value, json};

use super::accounts::EnvOptions;
use super::direct::Direct;
use super::groups::Party;
use super::harness::{SIGNED_AT, new_key};
use super::notifications::feed;
use super::push::{Browser, VAPID_PRIVATE_KEY, quick};
use super::remote_peer::RemotePeer;

/// [`Direct`]'s cast on a provider with Web Push, and the push service.
pub struct DirectPush {
    /// The provider and its users (alice is the callee).
    pub d: Direct,
    /// The push service every browser here uses.
    pub peer: RemotePeer,
}

impl DirectPush {
    pub async fn new() -> Self {
        Self::with(quick(), None).await
    }

    /// Pushes paced by `pace`, and direct calls ringing for `ring` (or
    /// [`super::direct::RING`]).
    pub async fn with(pace: Pace, ring: Option<Duration>) -> Self {
        let peer = RemotePeer::start().await;
        let d = Direct::build(EnvOptions {
            calls: true,
            vapid: Some(VAPID_PRIVATE_KEY),
            outbound: Some(Arc::new(peer.allowed_client())),
            push_allow_hosts: peer.authorities(),
            push_bounds: Some((pace, Limits::default())),
            call_ring: ring,
            ..EnvOptions::default()
        })
        .await;
        Self { d, peer }
    }

    /// A browser of `by`'s device key, subscribed, whose push service
    /// accepts at `path`.
    pub async fn browser(&self, by: &Party, path: &str) -> Browser {
        let b = Browser::at(&self.peer, path);
        b.subscribe(&self.d.env, by).await;
        b
    }

    /// Another device of `who`: a new device key of the same account.
    pub async fn device(&self, who: &Party) -> Party {
        let store = &self.d.env.state.accounts.store;
        let handle = who.actor.split('@').next().unwrap();
        let user = store.find_user(handle).await.unwrap().unwrap();
        let key = new_key();
        let dk = store
            .add_device_key(
                &user,
                &B64.encode(key.verifying_key().to_bytes()),
                "Ed25519",
                "test",
                SIGNED_AT.unix_timestamp(),
            )
            .await
            .unwrap();
        Party {
            actor: who.actor.clone(),
            key,
            key_id: dk.key_id,
        }
    }

    /// Wait until every `missedCall` entry and push owed so far is made,
    /// sent or given up on.
    pub async fn flush(&self) {
        let state = &self.d.env.state;
        let calls = state.calls.as_ref().unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            calls.flush_notices().await;
            state.push.as_ref().unwrap().flush().await;
        })
        .await
        .expect("the notices and the push queue drain");
    }

    /// `who`'s `missedCall` entries, newest first, schema-valid.
    pub async fn missed_calls(&self, who: &Party) -> Vec<Value> {
        self.flush().await;
        let page = feed(&self.d.env, who, "?type=missedCall").await;
        page["items"].as_array().unwrap().clone()
    }

    /// `who`'s count of unseen missed calls.
    pub async fn missed_count(&self, who: &Party) -> Value {
        feed(&self.d.env, who, "").await["counts"]["missedCall"].clone()
    }
}

/// The `data.type` of each of `pushes`, in order.
pub fn kinds(pushes: &[Value]) -> Vec<String> {
    pushes
        .iter()
        .map(|p| p["data"]["type"].as_str().unwrap().to_owned())
        .collect()
}

/// The ring push of `call` from `caller` (named as a push names it), a
/// video call.
pub fn ring_push(caller: &str, call: &str, dm_id: &str) -> Value {
    json!({
        "title": format!("Call from {caller}"),
        "body": "Video call",
        "tag": format!("call:{call}"),
        "data": {"type": "call", "callId": call, "dmId": dm_id, "video": true},
    })
}

/// The ring-ended push of `call`, ended for `reason`.
pub fn ended_push(caller: &str, call: &str, dm_id: &str, reason: &str, body: &str) -> Value {
    json!({
        "title": format!("Call from {caller}"),
        "body": body,
        "tag": format!("call:{call}"),
        "data": {"type": "callEnded", "callId": call, "dmId": dm_id, "reason": reason},
    })
}

/// The missed-call push of `call`, a video call.
pub fn missed_push(caller: &str, call: &str, dm_id: &str) -> Value {
    json!({
        "title": format!("Missed call from {caller}"),
        "body": "Missed video call",
        "tag": format!("dm:{dm_id}"),
        "data": {"type": "missedCall", "callId": call, "dmId": dm_id, "video": true},
    })
}
