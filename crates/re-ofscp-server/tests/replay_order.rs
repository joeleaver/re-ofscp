//! Where the replay store's capacity limits and restart warm-up sit in the
//! verification order (§4.5; docs/decisions/0001, "Order"): after steps 1–5
//! and the §8 deny check, before any key lookup. A request answered without
//! verifying its signature keeps its own answer.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use axum::http::StatusCode;
use common::harness::*;
use common::ws::denying;
use re_ofscp_server::federation::FederationPolicy;
use re_ofscp_server::replay::{NonceUse, ReplayLimits, ReplayStore, SignerKind};
use re_ofscp_server::signing::canonical::{sign, ws_canonical_string};
use re_ofscp_server::signing::{
    KeyFuture, KeyResolver, Requester, Resolved, VerifyError, WsAuthenticate, WsVerified,
};
use re_ofscp_types::{Actor, Authority};

const ALICE: &str = "alice@providera.com";
const BOB: &str = "bob@chat.evil.example";
const KEY_ID: &str = "dk_abc123xyz";
const NOW: &str = "2026-01-01T12:00:00Z";
/// Within the skew, and covered by the harness store's warm-up.
const WARMING: &str = "2026-01-01T11:59:59Z";
const CHALLENGE: &str = "challenge-0123456789";

/// An expected refusal: status, problem `detail` and `Retry-After`.
type Answer = (StatusCode, &'static str, Option<&'static str>);

const BAD_DIGEST: Answer = (
    StatusCode::BAD_REQUEST,
    "X-OFSCP-Content-Digest does not match the body",
    None,
);
const STALE: Answer = (
    StatusCode::UNAUTHORIZED,
    "X-OFSCP-Timestamp is outside the allowed clock skew",
    None,
);
const REPLAYED: Answer = (
    StatusCode::UNAUTHORIZED,
    "nonce already used for this key",
    None,
);
const DENIED: Answer = (
    StatusCode::FORBIDDEN,
    "federation with the signer's provider is not permitted",
    None,
);
const PROVIDER: Answer = (
    StatusCode::UNAUTHORIZED,
    "this route does not accept provider signatures",
    None,
);
const WARM_UP: Answer = (
    StatusCode::SERVICE_UNAVAILABLE,
    "provider is warming up after a restart; re-sign and retry shortly",
    Some("1"),
);
const STORE_FULL: Answer = (
    StatusCode::SERVICE_UNAVAILABLE,
    "replay store is full",
    Some("301"),
);
const OVER_QUOTA: Answer = (
    StatusCode::TOO_MANY_REQUESTS,
    "too many signed requests from this signer; slow down",
    Some("301"),
);

/// Every actor's key is the vector key. Counts lookups; with `fill` set, a
/// lookup also records a nonce of the named local signer there.
#[derive(Default)]
struct CountingKeys {
    lookups: AtomicUsize,
    fill: OnceLock<(Arc<ReplayStore>, &'static str)>,
}

impl KeyResolver for CountingKeys {
    fn resolve<'a>(
        &'a self,
        _actor: &'a Actor,
        _key_id: &'a str,
        _fresh: bool,
        _requester: &'a Requester,
    ) -> KeyFuture<'a> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if let Some((store, signer)) = self.fill.get() {
            record(store, signer, "dk_filler", "late");
        }
        Box::pin(async { Ok(Resolved::authoritative(Some(key().verifying_key()))) })
    }
}

/// `signer`'s use of a nonce at `SIGNED_AT`.
fn nonce_use<'a>(signer: &'a str, key_id: &'a str, nonce: &'a str) -> NonceUse<'a> {
    NonceUse {
        kind: SignerKind::Actor,
        signer,
        domain: signer.split_once('@').unwrap().1,
        key_id,
        nonce,
        signed_at: SIGNED_AT.unix_timestamp(),
    }
}

fn record(store: &ReplayStore, signer: &str, key_id: &str, nonce: &str) {
    let u = nonce_use(signer, key_id, nonce);
    store.record(&u, SIGNED_AT.unix_timestamp()).unwrap();
}

/// One way the store refuses for want of room.
struct Room {
    name: &'static str,
    limits: ReplayLimits,
    /// Who holds the only nonce there is room for.
    holder: &'static str,
    signer: &'static str,
    answer: Answer,
}

fn rooms() -> Vec<Room> {
    let quota = |name, limits, holder, signer| Room {
        name,
        limits,
        holder,
        signer,
        answer: OVER_QUOTA,
    };
    let pool = |name, limits, holder, signer| Room {
        answer: STORE_FULL,
        ..quota(name, limits, holder, signer)
    };
    let per_signer = |total| ReplayLimits {
        per_signer: 1,
        ..limits(total)
    };
    let per_domain = ReplayLimits {
        per_remote_domain: 1,
        ..limits(1000)
    };
    vec![
        quota("local signer quota", per_signer(1000), ALICE, ALICE),
        quota("remote signer quota", per_signer(1000), BOB, BOB),
        quota("remote domain quota", per_domain, "x@a.evil.example", BOB),
        pool("local pool", limits(1), "carol@providera.com", ALICE),
        pool("remote pool", limits(1), "x@other.example", BOB),
        // A full pool is `503` even for a signer over its quota.
        pool("local pool and quota", per_signer(1), ALICE, ALICE),
        pool("remote pool and quota", per_signer(1), BOB, BOB),
    ]
}

fn remote_rooms() -> impl Iterator<Item = Room> {
    rooms().into_iter().filter(|r| r.signer == BOB)
}

struct Setup {
    h: Harness,
    keys: Arc<CountingKeys>,
    policy: Arc<FederationPolicy>,
}

impl Setup {
    fn new(limits: ReplayLimits) -> Self {
        let keys = Arc::new(CountingKeys::default());
        let policy = Arc::new(FederationPolicy::open());
        let h = harness_policy(keys.clone(), SIGNED_AT, limits, None, policy.clone());
        Self { h, keys, policy }
    }

    fn full(room: &Room) -> Self {
        let s = Self::new(room.limits);
        record(&s.h.replay, room.holder, "dk_filler", "filler");
        s
    }

    fn deny_bob(&self) {
        let domain = Authority::parse_canonical("chat.evil.example").unwrap();
        self.policy.install(denying(&domain));
    }

    fn lookups(&self) -> usize {
        self.keys.lookups.load(Ordering::SeqCst)
    }

    fn held(&self) -> usize {
        self.h.replay.len(SIGNED_AT.unix_timestamp())
    }

    /// Send `req`; it must get `want`, with no key looked up and nothing
    /// recorded.
    async fn refused(&self, case: &str, req: Req, want: Answer) {
        let held = self.held();
        let (status, json, _, retry) = send(&self.h.app, req.build()).await;
        assert_eq!(
            (status, json["detail"].as_str(), retry.as_deref()),
            (want.0, Some(want.1), want.2),
            "{case}: {json}"
        );
        assert_eq!(self.lookups(), 0, "{case}: no key lookup");
        assert_eq!(self.held(), held, "{case}: nothing recorded");
    }

    /// Run a handshake for `actor` signed at `timestamp`: both stages, as the socket does.
    async fn handshake(&self, actor: &str, timestamp: &str) -> Result<WsVerified, VerifyError> {
        let canonical = ws_canonical_string("providera.com", CHALLENGE, timestamp).unwrap();
        let signature = sign(&key(), &canonical);
        let auth = WsAuthenticate {
            actor,
            key_id: KEY_ID,
            timestamp,
            signature: &signature,
        };
        let pre = self.h.verifier.ws_precheck(&auth, CHALLENGE)?;
        let requester = Requester::new("unknown");
        self.h.verifier.ws_complete(pre, &requester).await
    }
}

fn from(signer: &str, timestamp: &str) -> Req {
    Req {
        identity: ("x-ofscp-actor", signer.into()),
        timestamp: timestamp.into(),
        ..Req::vector()
    }
}

fn tampered(req: Req) -> Req {
    Req {
        send_body: Some("{}".into()),
        ..req
    }
}

#[tokio::test]
async fn a_valid_request_without_room_is_refused_before_any_key_lookup() {
    for room in rooms() {
        let s = Setup::full(&room);
        s.refused(room.name, from(room.signer, NOW), room.answer)
            .await;
    }
}

#[tokio::test]
async fn a_bad_digest_is_400_without_room() {
    for room in rooms() {
        let s = Setup::full(&room);
        let req = tampered(from(room.signer, NOW));
        s.refused(room.name, req, BAD_DIGEST).await;
    }
}

#[tokio::test]
async fn a_denied_signer_is_403_without_room() {
    for room in remote_rooms() {
        for timestamp in [NOW, WARMING] {
            let s = Setup::full(&room);
            s.deny_bob();
            s.refused(room.name, from(BOB, timestamp), DENIED).await;
            // Step 5 precedes the policy.
            let req = tampered(from(BOB, timestamp));
            s.refused(room.name, req, BAD_DIGEST).await;
        }
    }
}

#[tokio::test]
async fn a_provider_signature_keeps_its_answer_without_room() {
    for room in remote_rooms() {
        for timestamp in [NOW, WARMING] {
            let s = Setup::full(&room);
            let req = Req {
                identity: ("x-ofscp-provider", "chat.evil.example".into()),
                ..from(BOB, timestamp)
            };
            s.refused(room.name, req.clone(), PROVIDER).await;
            s.deny_bob();
            s.refused(room.name, req, DENIED).await;
        }
    }
}

#[tokio::test]
async fn a_recorded_nonce_is_a_replay_without_room() {
    for signer in [ALICE, BOB] {
        let s = Setup::new(limits(1));
        record(&s.h.replay, signer, KEY_ID, &Req::vector().nonce);
        s.refused(signer, from(signer, NOW), REPLAYED).await;
    }
}

#[tokio::test]
async fn the_warm_up_answers_before_capacity() {
    for room in rooms() {
        let s = Setup::full(&room);
        let req = from(room.signer, WARMING);
        s.refused(room.name, req.clone(), WARM_UP).await;
        s.refused(room.name, tampered(req), BAD_DIGEST).await;
    }
}

#[tokio::test]
async fn during_the_warm_up_a_permitted_actor_gets_each_earlier_steps_error() {
    for signer in [ALICE, BOB] {
        let s = Setup::new(limits(1000));
        let req = from(signer, WARMING);
        // The request itself would meet the warm-up.
        s.refused(signer, req.clone(), WARM_UP).await;
        // Step 3: a timestamp outside the skew.
        let stale = from(signer, "2026-01-01T11:54:59Z");
        s.refused(signer, stale, STALE).await;
        // Step 5: a bad digest.
        s.refused(signer, tampered(req.clone()), BAD_DIGEST).await;
        // Step 4: a nonce already recorded, which precedes the digest.
        record(&s.h.replay, signer, KEY_ID, &req.nonce);
        s.refused(signer, req.clone(), REPLAYED).await;
        s.refused(signer, tampered(req), REPLAYED).await;
    }
}

/// Fill the store with `filler`'s entry between `check` and `record`: the
/// re-check must answer `want` over HTTP, and let a handshake through
/// (§4.5 *Replay store*: a full store or a quota does not affect it).
async fn re_check_answers(case: &str, limits: ReplayLimits, filler: &'static str, want: Answer) {
    let at = SIGNED_AT.unix_timestamp();
    let filled_late = || {
        let s = Setup::new(limits);
        assert!(s.keys.fill.set((s.h.replay.clone(), filler)).is_ok());
        s
    };
    let s = filled_late();
    let (status, json, _, retry) = send(&s.h.app, Req::vector().build()).await;
    assert_eq!(
        (status, json["detail"].as_str(), retry.as_deref()),
        (want.0, Some(want.1), want.2),
        "{case}: {json}"
    );
    assert_eq!(s.lookups(), 1, "{case}: there was room before verification");
    // Only the filler's entry: nothing evicted, nothing recorded.
    assert_eq!(s.held(), 1, "{case}");
    let held = nonce_use(filler, "dk_filler", "late");
    assert!(s.h.replay.check_unseen(&held, at).is_err(), "{case}");

    let s = filled_late();
    let verified = s.handshake(ALICE, NOW).await;
    assert!(verified.is_ok(), "{case}: {:?}", verified.err());
    // The filler's entry and the handshake's own.
    assert_eq!((s.lookups(), s.held()), (1, 2), "{case}");
}

#[tokio::test]
async fn a_store_filled_during_verification_is_refused_at_the_re_check() {
    let per_signer = |total| ReplayLimits {
        per_signer: 1,
        ..limits(total)
    };
    re_check_answers("pool", limits(1), "dave@providera.com", STORE_FULL).await;
    re_check_answers("quota", per_signer(1000), ALICE, OVER_QUOTA).await;
    re_check_answers("pool and quota", per_signer(1), ALICE, STORE_FULL).await;
}

#[tokio::test]
async fn forged_requests_do_not_use_up_the_claimed_signers_share() {
    let s = Setup::new(ReplayLimits {
        per_signer: 1,
        ..limits(1)
    });
    for i in 0..5 {
        let forged = Req {
            nonce: format!("forged-nonce-{i}"),
            signature: Some(sign(&new_key(), "anything")),
            ..Req::vector()
        };
        let (status, json, _, _) = send(&s.h.app, forged.build()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    }
    let (status, _, text, _) = send(&s.h.app, Req::vector().build()).await;
    assert_eq!(status, StatusCode::OK, "{text}");
}

#[tokio::test]
async fn the_websocket_handshake_follows_the_same_order() {
    for room in rooms() {
        let s = Setup::full(&room);
        // §4.5 *Replay store*: want of room does not affect a handshake. It
        // is recorded beside the filler, in the handshakes' own part.
        let verified = s.handshake(room.signer, NOW).await;
        assert!(verified.is_ok(), "{}: {:?}", room.name, verified.err());
        assert_eq!((s.lookups(), s.held()), (1, 2), "{}", room.name);
        if room.signer != BOB {
            continue;
        }
        // The deny check comes before the key, room or not.
        let s = Setup::full(&room);
        s.deny_bob();
        let err = s.handshake(BOB, NOW).await.unwrap_err();
        assert!(
            matches!(err, VerifyError::FederationDenied),
            "{}: {err:?}",
            room.name
        );
        assert_eq!((s.lookups(), s.held()), (0, 1), "{}", room.name);
    }
    // A replay of the challenge is found at step 4, room or not.
    let s = Setup::new(limits(1));
    record(&s.h.replay, ALICE, KEY_ID, CHALLENGE);
    let err = s.handshake(ALICE, NOW).await.unwrap_err();
    assert!(matches!(err, VerifyError::Replayed), "{err:?}");
}

#[tokio::test]
async fn the_websocket_handshake_is_exempt_from_the_warm_up() {
    for signer in [ALICE, BOB] {
        let s = Setup::new(limits(1000));
        // A signed request of the same second meets the warm-up.
        s.refused(signer, from(signer, WARMING), WARM_UP).await;
        let verified = s.handshake(signer, WARMING).await;
        let actor = verified.map(|v| v.actor.to_string());
        assert!(
            matches!(&actor, Ok(a) if a == signer),
            "{signer}: {actor:?}"
        );
        assert_eq!((s.lookups(), s.held()), (1, 1), "{signer}");
    }
}

/// One store for both (requirement 2): a nonce a handshake used is a
/// replay for a signed request by the same signer and key.
#[tokio::test]
async fn a_nonce_used_by_a_handshake_is_a_replay_for_a_request() {
    let same = || Req {
        nonce: CHALLENGE.into(),
        ..from(ALICE, NOW)
    };
    let (status, json, _, _) = send(&Setup::new(limits(8)).h.app, same().build()).await;
    assert!(status.is_success(), "unused, the nonce is fine: {json}");

    let s = Setup::new(limits(8));
    s.handshake(ALICE, NOW).await.unwrap();
    let lookups = s.lookups();
    let (status, json, _, _) = send(&s.h.app, same().build()).await;
    assert_eq!(
        (status, json["detail"].as_str()),
        (REPLAYED.0, Some(REPLAYED.1))
    );
    assert_eq!((s.lookups(), s.held()), (lookups, 1));
    // Another nonce of the same signer is not.
    let (status, json, _, _) = send(&s.h.app, from(ALICE, NOW).build()).await;
    assert!(status.is_success(), "{json}");
}
