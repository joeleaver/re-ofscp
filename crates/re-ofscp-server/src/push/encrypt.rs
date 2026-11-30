//! Message encryption for Web Push (RFC 8291 over RFC 8188 `aes128gcm`): one
//! record, with an ephemeral key and salt made for this message.

use std::fmt;

use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes128Gcm, KeyInit as _, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

/// The record size a message declares (RFC 8188 §2): the 4096 bytes every
/// push service must accept (RFC 8030 §7.2).
const RECORD_SIZE: u32 = 4096;
/// Salt, record size, key id length, and the key id (our public key).
const HEADER_LEN: usize = 16 + 4 + 1 + 65;
const TAG_LEN: usize = 16;
/// Every plaintext is padded to this many bytes (its delimiter included), so
/// a push's size says nothing about its text.
pub const PADDED_LEN: usize = 3072;

/// Why a message was not encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EncryptError {
    #[error("the payload is too long for one push")]
    TooLong,
    #[error("no randomness available")]
    Random,
    #[error("the cipher refused")]
    Cipher,
}

/// A subscription's keys, checked: a point on the curve and a 16-byte
/// secret. `Debug` shows neither.
#[derive(Clone)]
pub struct Recipient {
    public: PublicKey,
    auth: [u8; 16],
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipient").finish_non_exhaustive()
    }
}

fn decode(v: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(v)
        .or_else(|_| URL_SAFE.decode(v))
        .ok()
}

impl Recipient {
    /// The keys a browser gave (§10.3), base64url with or without padding:
    /// `p256dh` an uncompressed P-256 point, `auth` 16 bytes.
    pub fn parse(p256dh: &str, auth: &str) -> Option<Self> {
        let point = decode(p256dh).filter(|p| p.len() == 65 && p[0] == 4)?;
        Some(Self {
            public: PublicKey::from_sec1_bytes(&point).ok()?,
            auth: decode(auth)?.try_into().ok()?,
        })
    }

    /// `p256dh` and `auth` as they are stored: base64url without padding.
    pub fn encoded(&self) -> (String, String) {
        let point = self.public.to_encoded_point(false);
        (
            URL_SAFE_NO_PAD.encode(point.as_bytes()),
            URL_SAFE_NO_PAD.encode(self.auth),
        )
    }

    /// Whether `stored`, as [`Recipient::encoded`] gave it, is this
    /// recipient's `auth`: the decoded bytes, in constant time.
    pub fn has_auth(&self, stored: &str) -> bool {
        decode(stored).is_some_and(|s| s.ct_eq(&self.auth).into())
    }

    /// `plaintext` encrypted to this recipient under a fresh key and salt,
    /// padded to [`PADDED_LEN`].
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, EncryptError> {
        if plaintext.len() >= PADDED_LEN {
            return Err(EncryptError::TooLong);
        }
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).map_err(|_| EncryptError::Random)?;
        self.seal(plaintext, PADDED_LEN, &ephemeral()?, salt)
    }

    /// `plaintext` in one record, padded to `padded` bytes with the
    /// delimiter.
    fn seal(
        &self,
        plaintext: &[u8],
        padded: usize,
        ephemeral: &SecretKey,
        salt: [u8; 16],
    ) -> Result<Vec<u8>, EncryptError> {
        let ours = ephemeral.public_key().to_encoded_point(false);
        let theirs = self.public.to_encoded_point(false);
        // RFC 8291 §3.4: the shared secret, mixed with the auth secret and
        // both public keys.
        let shared =
            p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), self.public.as_affine());
        let mut info = b"WebPush: info\0".to_vec();
        info.extend_from_slice(theirs.as_bytes());
        info.extend_from_slice(ours.as_bytes());
        let ikm: [u8; 32] = expand(&self.auth, shared.raw_secret_bytes(), &info)?;
        let key: [u8; 16] = expand(&salt, &ikm, b"Content-Encoding: aes128gcm\0")?;
        let nonce: [u8; 12] = expand(&salt, &ikm, b"Content-Encoding: nonce\0")?;

        let mut record = plaintext.to_vec();
        record.push(2); // the last record's delimiter (RFC 8188 §2)
        record.resize(padded.max(record.len()), 0);
        let sealed = Aes128Gcm::new_from_slice(&key)
            .map_err(|_| EncryptError::Cipher)?
            .encrypt(Nonce::from_slice(&nonce), record.as_slice())
            .map_err(|_| EncryptError::Cipher)?;

        let mut out = Vec::with_capacity(HEADER_LEN + record.len() + TAG_LEN);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
        out.push(65);
        out.extend_from_slice(ours.as_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }
}

fn expand<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; N], EncryptError> {
    let mut out = [0; N];
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .map_err(|_| EncryptError::Cipher)?;
    Ok(out)
}

/// A fresh P-256 private key.
fn ephemeral() -> Result<SecretKey, EncryptError> {
    // Random bytes are no valid key about once in 2³²; a few tries suffice.
    for _ in 0..4 {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|_| EncryptError::Random)?;
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
    Err(EncryptError::Random)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8291 §5 and Appendix A.
    const PLAINTEXT: &[u8] = b"When I grow up, I want to be a watermelon";
    const AS_PRIVATE: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";
    const UA_PRIVATE: &str = "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94";
    const UA_PUBLIC: &str = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcx\
                             aOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
    const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
    const SALT: &str = "DGv6ra1nlYgDCS1FRnbzlw";
    const MESSAGE: &str = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml\
                           mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT\
                           pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN";

    fn secret(v: &str) -> SecretKey {
        SecretKey::from_slice(&URL_SAFE_NO_PAD.decode(v).unwrap()).unwrap()
    }

    #[test]
    fn the_rfc_8291_example_byte_for_byte() {
        let to = Recipient::parse(UA_PUBLIC, AUTH).unwrap();
        let salt = URL_SAFE_NO_PAD.decode(SALT).unwrap().try_into().unwrap();
        let sealed = to.seal(PLAINTEXT, 0, &secret(AS_PRIVATE), salt).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.encode(sealed), MESSAGE);
    }

    /// What the browser does (RFC 8291 §3.4).
    fn decrypt(ua: &SecretKey, auth: &[u8], message: &[u8]) -> Vec<u8> {
        let (salt, rest) = message.split_at(16);
        assert_eq!(rest[..5], [0, 0, 16, 0, 65]);
        let (ours, sealed) = rest[5..].split_at(65);
        let sender = PublicKey::from_sec1_bytes(ours).unwrap();
        let shared = p256::ecdh::diffie_hellman(ua.to_nonzero_scalar(), sender.as_affine());
        let mut info = b"WebPush: info\0".to_vec();
        info.extend_from_slice(ua.public_key().to_encoded_point(false).as_bytes());
        info.extend_from_slice(ours);
        let ikm: [u8; 32] = expand(auth, shared.raw_secret_bytes(), &info).unwrap();
        let key: [u8; 16] = expand(salt, &ikm, b"Content-Encoding: aes128gcm\0").unwrap();
        let nonce: [u8; 12] = expand(salt, &ikm, b"Content-Encoding: nonce\0").unwrap();
        Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(Nonce::from_slice(&nonce), sealed)
            .unwrap()
    }

    #[test]
    fn every_message_has_one_size_and_its_own_key_and_salt() {
        let to = Recipient::parse(UA_PUBLIC, AUTH).unwrap();
        let auth = URL_SAFE_NO_PAD.decode(AUTH).unwrap();
        let (a, b) = (to.encrypt(b"short").unwrap(), to.encrypt(b"short").unwrap());
        assert_ne!(a[..16], b[..16]);
        assert_ne!(a[21..86], b[21..86]);
        assert_eq!(a.len(), to.encrypt(&[b'x'; 900]).unwrap().len());
        assert_eq!(a.len(), HEADER_LEN + PADDED_LEN + TAG_LEN);
        assert!(a.len() <= RECORD_SIZE as usize);
        let plain = decrypt(&secret(UA_PRIVATE), &auth, &a);
        assert!(plain.starts_with(b"short\x02\0\0"));
        let longest = [b'x'; PADDED_LEN - 1];
        assert!(to.encrypt(&longest).is_ok());
        assert_eq!(to.encrypt(&[0; PADDED_LEN]), Err(EncryptError::TooLong));
    }

    #[test]
    fn keys_are_checked_and_stored_without_padding() {
        let padded = format!("{UA_PUBLIC}=");
        let to = Recipient::parse(&padded, &format!("{AUTH}==")).unwrap();
        assert_eq!(to.encoded(), (UA_PUBLIC.to_owned(), AUTH.to_owned()));
        let point = URL_SAFE_NO_PAD.decode(UA_PUBLIC).unwrap();
        let mut off_curve = point.clone();
        off_curve[64] ^= 1;
        let compressed = secret(UA_PRIVATE).public_key().to_encoded_point(true);
        for bad in [
            off_curve.as_slice(),
            compressed.as_bytes(),
            &point[..64],
            &[0],
            &[],
        ] {
            let bad = URL_SAFE_NO_PAD.encode(bad);
            assert!(Recipient::parse(&bad, AUTH).is_none(), "{bad}");
        }
        for bad in ["", "AAAA", "not base64!", UA_PUBLIC] {
            assert!(Recipient::parse(UA_PUBLIC, bad).is_none(), "{bad}");
        }
    }
}
