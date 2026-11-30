//! The provider's VAPID key (RFC 8292): the `VAPID_PRIVATE_KEY` secret, and
//! the `Authorization` value that identifies us to a push service.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};

/// How long a token is good for: RFC 8292 §2 allows at most 24 hours.
const TOKEN_SECS: i64 = 12 * 60 * 60;

/// A VAPID key pair. `Debug` shows only the public key.
#[derive(Clone)]
pub struct VapidKey {
    signing: SigningKey,
    public: String,
}

impl fmt::Debug for VapidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VapidKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl VapidKey {
    /// The pair whose private key is `bytes`, unless that is not a valid
    /// P-256 private key (zero, or not below the curve's order: a chance of
    /// about 2⁻³² for random bytes).
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let signing = SigningKey::from_slice(bytes).ok()?;
        let point = signing.verifying_key().to_encoded_point(false);
        Some(Self {
            public: B64.encode(point.as_bytes()),
            signing,
        })
    }

    /// The public key as §10.3 publishes it: the uncompressed point,
    /// base64url without padding.
    pub fn public_key(&self) -> &str {
        &self.public
    }

    /// The `Authorization` value for a push to `origin` (RFC 8292 §3) at
    /// `now` (unix seconds), naming `subject` as whom to contact.
    pub fn authorization(&self, origin: &str, subject: &str, now: i64) -> String {
        let header = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = serde_json::json!({
            "aud": origin,
            "exp": now.saturating_add(TOKEN_SECS),
            "sub": subject,
        });
        let unsigned = format!("{header}.{}", B64.encode(claims.to_string()));
        let signature: Signature = self.signing.sign(unsigned.as_bytes());
        format!(
            "vapid t={unsigned}.{}, k={}",
            B64.encode(signature.to_bytes()),
            self.public
        )
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier as _;

    use super::*;

    #[test]
    fn the_token_verifies_under_the_published_key() {
        let key = VapidKey::from_bytes(&[7; 32]).unwrap();
        let value = key.authorization("https://push.example", "mailto:ops@a.example", 1_000_000);
        let (t, k) = value
            .strip_prefix("vapid t=")
            .and_then(|v| v.split_once(", k="))
            .unwrap();
        assert_eq!(k, key.public_key());
        let point = B64.decode(k).unwrap();
        assert_eq!((point.len(), point[0]), (65, 4));
        let parts: Vec<&str> = t.split('.').collect();
        let [head, claims, sig] = parts[..] else {
            panic!("{t}");
        };
        let json = |p: &str| -> serde_json::Value {
            serde_json::from_slice(&B64.decode(p).unwrap()).unwrap()
        };
        assert_eq!(
            json(head),
            serde_json::json!({"typ": "JWT", "alg": "ES256"})
        );
        assert_eq!(
            json(claims),
            serde_json::json!({
                "aud": "https://push.example",
                "exp": 1_000_000 + 43_200,
                "sub": "mailto:ops@a.example",
            })
        );
        let sig = Signature::from_slice(&B64.decode(sig).unwrap()).unwrap();
        VerifyingKey::from_sec1_bytes(&point)
            .unwrap()
            .verify(format!("{head}.{claims}").as_bytes(), &sig)
            .unwrap();
    }

    #[test]
    fn a_key_keeps_its_private_half_out_of_debug() {
        let key = VapidKey::from_bytes(&[7; 32]).unwrap();
        let shown = format!("{key:?}");
        assert!(!shown.contains("7, 7"), "{shown}");
        assert!(!shown.contains(&"07".repeat(8)), "{shown}");
        assert!(VapidKey::from_bytes(&[0; 32]).is_none());
        assert!(VapidKey::from_bytes(&[0xff; 32]).is_none());
    }
}
