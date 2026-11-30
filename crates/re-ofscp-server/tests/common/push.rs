//! Web Push (§10.3; tests/push*.rs): a provider that offers it, and a
//! browser and its push service to send to.

use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes128Gcm, KeyInit as _, Nonce};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::{PublicKey, SecretKey};
use re_ofscp_server::outbound::OutboundClient;
use re_ofscp_server::push::Pace;
use re_ofscp_server::push::queue::Limits;
use serde_json::{Value, json};
use sha2::Sha256;

use super::accounts::{EnvOptions, env_with};
use super::groups::{Env, Party};
use super::messages::call;
use super::notifications::Cast;
use super::remote_peer::{Received, RemotePeer, Reply};
use super::{assert_valid, schema};

/// `VAPID_PRIVATE_KEY` in tests (bytes 64..96).
pub const VAPID_PRIVATE_KEY: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=";
/// Another one (bytes 0..32).
pub const OTHER_VAPID_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// Retries that do not slow a test down.
pub fn quick() -> Pace {
    Pace {
        retry_delay: Duration::from_millis(20),
        deadline: Duration::from_secs(60),
        ..Pace::default()
    }
}

/// A browser's subscription: what it gave the provider, and the private
/// key it kept.
pub struct Browser {
    pub endpoint: String,
    pub path: String,
    key: SecretKey,
    auth: [u8; 16],
}

/// A payload as a browser sees it.
impl Browser {
    /// A browser whose push service is `peer`, at `path`, which accepts.
    pub fn at(peer: &RemotePeer, path: &str) -> Self {
        peer.set(path, Reply::new(201, ""));
        Self::new(&peer.authority().to_string(), path)
    }

    /// A browser whose endpoint is `https://{authority}{path}`.
    pub fn new(authority: &str, path: &str) -> Self {
        Self {
            endpoint: format!("https://{authority}{path}"),
            path: path.to_owned(),
            key: SecretKey::from_slice(&super::harness::new_key().to_bytes()).unwrap(),
            auth: *b"0123456789abcdef",
        }
    }

    /// The subscribe body, schema-valid.
    pub fn body(&self) -> Value {
        let body = json!({
            "endpoint": self.endpoint,
            "keys": {
                "p256dh": B64.encode(self.key.public_key().to_encoded_point(false).as_bytes()),
                "auth": B64.encode(self.auth),
            },
        });
        assert_valid(&schema("push-subscribe-request.json"), &body);
        body
    }

    /// Subscribe as `by`; the subscription's id.
    pub async fn subscribe(&self, env: &Env, by: &Party) -> String {
        let (s, b) = call(env, Some(by), "POST", SUBSCRIBE, Some(self.body())).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        assert_eq!(b.as_object().unwrap().len(), 1);
        b["id"].as_str().unwrap().to_owned()
    }

    /// Unsubscribe as `by`.
    pub async fn unsubscribe(&self, env: &Env, by: &Party) {
        let body = json!({"endpoint": self.endpoint});
        let (s, b) = call(env, Some(by), "POST", UNSUBSCRIBE, Some(body)).await;
        assert_eq!((s, b), (StatusCode::NO_CONTENT, Value::Null));
    }

    /// The payloads this browser was sent, decrypted and schema-valid.
    pub fn payloads(&self, peer: &RemotePeer) -> Vec<Value> {
        let schema = schema("push-payload.json");
        self.received(peer)
            .iter()
            .map(|r| {
                let payload = self.open(&r.body);
                assert_valid(&schema, &payload);
                payload
            })
            .collect()
    }

    /// The raw pushes this browser was sent.
    pub fn received(&self, peer: &RemotePeer) -> Vec<Received> {
        let mut all = peer.requests();
        all.retain(|r| r.path == self.path);
        all
    }

    /// Decrypt a push (RFC 8291 §3.4).
    pub fn open(&self, message: &[u8]) -> Value {
        let expand = |salt: &[u8], ikm: &[u8], info: &[u8], n: usize| {
            let mut out = vec![0; n];
            Hkdf::<Sha256>::new(Some(salt), ikm)
                .expand(info, &mut out)
                .unwrap();
            out
        };
        let (salt, rest) = message.split_at(16);
        assert_eq!(rest[..5], [0, 0, 16, 0, 65]);
        let (theirs, sealed) = rest[5..].split_at(65);
        let sender = PublicKey::from_sec1_bytes(theirs).unwrap();
        let shared = p256::ecdh::diffie_hellman(self.key.to_nonzero_scalar(), sender.as_affine());
        let mut info = b"WebPush: info\0".to_vec();
        info.extend_from_slice(self.key.public_key().to_encoded_point(false).as_bytes());
        info.extend_from_slice(theirs);
        let ikm = expand(&self.auth, shared.raw_secret_bytes(), &info, 32);
        let key = expand(salt, &ikm, b"Content-Encoding: aes128gcm\0", 16);
        let nonce = expand(salt, &ikm, b"Content-Encoding: nonce\0", 12);
        let record = Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(Nonce::from_slice(&nonce), sealed)
            .unwrap();
        let end = record.iter().rposition(|b| *b != 0).unwrap();
        assert_eq!(record[end], 2, "the last record's delimiter");
        serde_json::from_slice(&record[..end]).unwrap()
    }
}

pub const PUBLIC_KEY: &str = "/api/push/public-key";
pub const SUBSCRIBE: &str = "/api/push/subscribe";
pub const UNSUBSCRIBE: &str = "/api/push/unsubscribe";

/// The cast on a provider with Web Push, and a push service it may reach.
pub struct PushCast {
    pub peer: RemotePeer,
    pub cast: Cast,
}

impl PushCast {
    pub async fn new() -> Self {
        Self::with(quick(), Limits::default()).await
    }

    pub async fn with(pace: Pace, limits: Limits) -> Self {
        let peer = RemotePeer::start().await;
        let client = peer.allowed_client();
        Self::through(peer, client, pace, limits).await
    }

    /// The cast on a provider making its requests through `client`.
    pub async fn through(
        peer: RemotePeer,
        client: OutboundClient,
        pace: Pace,
        limits: Limits,
    ) -> Self {
        let env = env_with(EnvOptions {
            vapid: Some(VAPID_PRIVATE_KEY),
            outbound: Some(Arc::new(client)),
            push_bounds: Some((pace, limits)),
            ..Default::default()
        })
        .await;
        Self {
            peer,
            cast: Cast::over(env).await,
        }
    }

    pub fn push(&self) -> &re_ofscp_server::push::Push {
        self.cast.env.state.push.as_ref().unwrap()
    }

    /// Wait until every push owed so far is sent or given up on.
    pub async fn flush(&self) {
        self.cast.env.state.notifications.flush().await;
        tokio::time::timeout(Duration::from_secs(30), self.push().flush())
            .await
            .expect("the push queue drains");
    }

    /// A browser of `by`, subscribed, whose push service accepts at `path`.
    pub async fn browser(&self, by: &Party, path: &str) -> Browser {
        let b = Browser::at(&self.peer, path);
        b.subscribe(&self.cast.env, by).await;
        b
    }
}
