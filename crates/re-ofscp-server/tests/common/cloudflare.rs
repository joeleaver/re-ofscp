//! A local https stand-in for Cloudflare Realtime TURN's API (§9.4,
//! §9.9; decision 0028, *ICE servers and TURN*), for the calls tests.

use re_ofscp_server::outbound::service::{ServiceClient, ServiceConfig};
use serde_json::{Value, json};

use super::remote_peer::RemotePeer;

/// The TURN key id the tests configure.
pub const KEY_ID: &str = "0123abcd";
/// The API token the tests configure; never printed.
pub const TOKEN: &str = "cf-api-token-not-for-printing";
/// The mint endpoint for [`KEY_ID`].
pub const MINT: &str = "/v1/turn/keys/0123abcd/credentials/generate-ice-servers";
/// The TURN credential [`answer`] carries; never printed.
pub const CRED: &str = "minted-credential-not-for-printing";

/// A client for `peer`, standing in for Cloudflare's origin, with `tweak`
/// applied to its settings.
pub fn stand_in(peer: &RemotePeer, tweak: impl FnOnce(&mut ServiceConfig)) -> ServiceClient {
    let mut service = ServiceConfig {
        extra_roots: vec![peer.ca_der.clone()],
        public_only: false,
        ..ServiceConfig::new()
    };
    tweak(&mut service);
    ServiceClient::new(&format!("https://localhost:{}", peer.port), &service).unwrap()
}

/// What Cloudflare answers a mint with.
pub fn answer() -> Value {
    json!({
        "iceServers": [
            { "urls": ["stun:stun.cloudflare.com:3478", "stun:stun.cloudflare.com:443"] },
            {
                "urls": [
                    "turn:turn.cloudflare.com:3478?transport=udp",
                    "turn:turn.cloudflare.com:3478?transport=tcp",
                    "turns:turn.cloudflare.com:443?transport=tcp"
                ],
                "username": "a1b2c3d4",
                "credential": CRED
            }
        ]
    })
}
