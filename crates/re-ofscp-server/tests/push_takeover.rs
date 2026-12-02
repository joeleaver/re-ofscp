//! Subscribing another user's push endpoint (lost-conn/ofscp#49 §10.3;
//! docs/decisions/0024): it moves only to someone with its `auth` secret.

mod common;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE;
use common::groups::{Env, Party};
use common::messages::{assert_problem, call};
use common::push::{Browser, PushCast, SUBSCRIBE, mention};
use common::races::{RACERS, db, race};
use common::rhypedb::RhypeServer;
use common::ws::denying;
use ofscp_core::Actor;
use p256::elliptic_curve::sec1::ToEncodedPoint as _;
use re_ofscp_server::db::{Db, Ql};
use re_ofscp_server::push::encrypt::Recipient;
use re_ofscp_server::push::request::Endpoint;
use re_ofscp_server::push::store::{MAX_PER_USER, StoredSubscription, SubscriptionStore};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

const OTHER: [u8; 16] = *b"fedcba9876543210";
const THIRD: [u8; 16] = *b"another secret!!";

/// Every field of a row.
#[derive(Deserialize, Debug, Clone, PartialEq, PartialOrd)]
struct Row {
    id: String,
    key: String,
    owner: String,
    endpoint: String,
    p256dh: String,
    auth: String,
    vapid: String,
    key_id: String,
    rev: String,
    failures: i64,
    skip_until: i64,
    updated_at: i64,
}

/// All rows, in order of their ids.
async fn rows(db: &Db) -> Vec<Row> {
    let q = Ql::new("PushSubscription.limit(100)");
    let found = db.fetch::<Row>(&q).await.unwrap();
    let mut rows: Vec<Row> = found.into_iter().map(|r| r.data).collect();
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    rows
}

async fn send(env: &Env, by: &Party, body: Value) -> (StatusCode, Value) {
    call(env, Some(by), "POST", SUBSCRIBE, Some(body)).await
}

/// `by`'s subscribe with `browser` is `409`, changes no row and quotes
/// nothing of it.
async fn refused(env: &Env, by: &Party, browser: &Browser) {
    let before = rows(&env.state.db).await;
    let (s, b) = send(env, by, browser.body()).await;
    assert_problem(s, StatusCode::CONFLICT, &b);
    assert_eq!(b["errorCode"], "conflict");
    let text = b.to_string();
    let auth = browser.body()["keys"]["auth"].as_str().unwrap().to_owned();
    assert!(!text.contains(&browser.path) && !text.contains(&auth));
    assert_eq!(rows(&env.state.db).await, before);
}

#[tokio::test]
async fn an_endpoint_moves_only_with_its_secret() {
    let p = PushCast::new().await;
    let (env, bob, carol) = (&p.cast.env, &p.cast.bob, &p.cast.carol);
    let bobs = p.browser(bob, "/sub/a").await;
    // Any spelling of the endpoint is bob's, and one wrong byte is wrong.
    let mut theirs = bobs.rekeyed(OTHER);
    refused(env, carol, &theirs).await;
    theirs.endpoint = theirs
        .endpoint
        .replace("https://localhost", "https://LOCALHOST");
    refused(env, carol, &theirs).await;
    for i in [0, 15] {
        let mut near = bobs.auth;
        near[i] ^= 1;
        refused(env, carol, &bobs.rekeyed(near)).await;
    }
    // Bob's pushes go on, encrypted to his keys.
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(bobs.payloads(&p.peer).len(), 1);
    // With the secret it moves, to the caller's device and keys.
    let before = rows(&env.state.db).await;
    let shared = bobs.rekeyed(bobs.auth);
    assert_eq!(shared.subscribe(env, carol).await, before[0].id);
    let after = rows(&env.state.db).await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].owner, carol.actor);
    assert_eq!(after[0].key_id, carol.key_id);
    assert_ne!(after[0].p256dh, before[0].p256dh);
    assert_ne!(after[0].rev, before[0].rev);
}

#[tokio::test]
async fn the_secret_is_compared_as_bytes() {
    let p = PushCast::new().await;
    let (env, bob, carol) = (&p.cast.env, &p.cast.bob, &p.cast.carol);
    let bobs = p.browser(bob, "/sub/a").await;
    // Padded: other text, the same bytes.
    let padded = |b: &Browser| {
        let mut body = b.body();
        let text = URL_SAFE.encode(b.auth);
        assert_ne!(body["keys"]["auth"], text.as_str());
        body["keys"]["auth"] = text.into();
        body
    };
    let (s, b) = send(env, carol, padded(&bobs.rekeyed(OTHER))).await;
    assert_problem(s, StatusCode::CONFLICT, &b);
    let (s, b) = send(env, carol, padded(&bobs)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    // And back, the other way round.
    bobs.subscribe(env, bob).await;
    // Also when the stored text is the padded one.
    let q = Ql::new("PushSubscription.filter(.owner == ")
        .str(&bob.actor)
        .raw(").update({ auth: ")
        .str(&URL_SAFE.encode(bobs.auth))
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
    refused(env, carol, &bobs.rekeyed(OTHER)).await;
    bobs.subscribe(env, carol).await;
}

#[tokio::test]
async fn one_s_own_endpoint_takes_new_keys() {
    let p = PushCast::new().await;
    let (env, bob, carol) = (&p.cast.env, &p.cast.bob, &p.cast.carol);
    let old = p.browser(bob, "/sub/a").await;
    let id = rows(&env.state.db).await[0].id.clone();
    let new = old.rekeyed(OTHER);
    assert_eq!(new.subscribe(env, bob).await, id);
    // From now on only the new secret counts.
    refused(env, carol, &old).await;
    mention(&p, "hi").await;
    p.flush().await;
    assert_eq!(new.payloads(&p.peer).len(), 1);
    new.subscribe(env, carol).await;
    // Nor may the former owner take it back with the first one.
    refused(env, bob, &old).await;
    // Once nobody's, it is anybody's.
    new.unsubscribe(env, carol).await;
    old.subscribe(env, bob).await;
}

#[tokio::test]
async fn a_refusal_evicts_nothing_and_leaves_what_is_known() {
    let p = PushCast::new().await;
    let (env, bob, carol) = (&p.cast.env, &p.cast.bob, &p.cast.carol);
    // Carol is found to have no subscription.
    let hi = common::messages::text("@carol@providera.com hi");
    common::messages::post(env, &p.cast.alice, &p.cast.chan, hi.clone()).await;
    p.flush().await;
    let queued = async || {
        let hold = p.push().hold();
        common::messages::post(env, &p.cast.alice, &p.cast.chan, hi.clone()).await;
        env.state.notifications.flush().await;
        let n = p.push().unfinished();
        drop(hold);
        p.flush().await;
        n
    };
    assert_eq!(queued().await, 0);
    let bobs = p.browser(bob, "/sub/bob").await;
    refused(env, carol, &bobs.rekeyed(OTHER)).await;
    assert_eq!(queued().await, 0, "still known to have none");
    // Full, a refused one drops none of hers; one that moves drops the
    // oldest.
    for i in 0..MAX_PER_USER {
        p.browser(carol, &format!("/sub/{i}")).await;
    }
    refused(env, carol, &bobs.rekeyed(OTHER)).await;
    let oldest = |rows: &[Row]| {
        let hers = rows.iter().filter(|r| r.owner == carol.actor);
        hers.min_by_key(|r| r.updated_at).unwrap().id.clone()
    };
    let first = oldest(&rows(&env.state.db).await);
    bobs.subscribe(env, carol).await;
    let after = rows(&env.state.db).await;
    assert_eq!(after.len(), MAX_PER_USER);
    assert!(
        after
            .iter()
            .all(|r| r.owner == carol.actor && r.id != first)
    );
    // She has some now.
    assert_eq!(queued().await, 1);
}

#[tokio::test]
async fn the_other_errors_come_first() {
    let p = PushCast::new().await;
    let (env, bob, carol) = (&p.cast.env, &p.cast.bob, &p.cast.carol);
    let theirs = p.browser(bob, "/sub/a").await.rekeyed(OTHER);
    let policy = env.state.federation.policy();
    policy.install(denying(&p.peer.authority()));
    let (s, b) = send(env, carol, theirs.body()).await;
    assert_problem(s, StatusCode::FORBIDDEN, &b);
    assert_eq!(b["errorCode"], "federation_denied", "{b}");
    let mut bad = theirs.body();
    bad["keys"]["auth"] = "AAAA".into();
    let (s, b) = send(env, carol, bad.clone()).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &b);
    policy.install(Default::default());
    let (s, b) = send(env, carol, bad).await;
    assert_problem(s, StatusCode::BAD_REQUEST, &b);
    // A refusal counts against the rate, so secrets cannot be tried freely.
    for _ in 0..20 {
        let (s, b) = send(env, carol, theirs.body()).await;
        assert_problem(s, StatusCode::CONFLICT, &b);
    }
    let (s, b) = send(env, carol, theirs.body()).await;
    assert_problem(s, StatusCode::TOO_MANY_REQUESTS, &b);
}

/// A stored subscription is its owner's, whatever its recorded device key.
#[tokio::test]
async fn a_row_without_a_device_key_is_still_its_owner_s() {
    let p = PushCast::new().await;
    let (env, bob, carol) = (&p.cast.env, &p.cast.bob, &p.cast.carol);
    let bobs = p.browser(bob, "/sub/a").await;
    let q = Ql::new("PushSubscription.filter(.owner == ")
        .str(&bob.actor)
        .raw(").update({ key_id: \"\" })");
    env.state.db.execute(&q).await.unwrap();
    refused(env, carol, &bobs.rekeyed(OTHER)).await;
    bobs.subscribe(env, carol).await;
}

fn recipient(auth: [u8; 16]) -> Recipient {
    let key = p256::SecretKey::from_slice(&common::harness::new_key().to_bytes()).unwrap();
    let point = key.public_key().to_encoded_point(false);
    let p256dh = URL_SAFE.encode(point.as_bytes());
    Recipient::parse(&p256dh, &URL_SAFE.encode(auth)).unwrap()
}

fn user(handle: &str) -> Actor {
    Actor::parse_canonical(&format!("{handle}@providera.com")).unwrap()
}

/// Whether `handle`'s subscribe of endpoint `n` with `auth` was allowed. Each
/// has a store of their own, so only the database is between them.
async fn bind(db: Arc<Db>, n: usize, handle: String, auth: [u8; 16]) -> bool {
    let endpoint = Endpoint::parse(&format!("https://push.example/{n}")).unwrap();
    SubscriptionStore::new(db)
        .subscribe(
            (&user(&handle), "key"),
            &endpoint,
            &recipient(auth),
            "vapid",
            1,
        )
        .await
        .unwrap()
        .is_some()
}

async fn stored(db: &Db, n: usize) -> StoredSubscription {
    let endpoint = Endpoint::parse(&format!("https://push.example/{n}")).unwrap();
    let q = Ql::new("PushSubscription.filter(.key == ")
        .str(&endpoint.key())
        .raw(")");
    let mut found = db.fetch::<StoredSubscription>(&q).await.unwrap();
    assert_eq!(found.len(), 1);
    found.remove(0).data
}

/// The owner replaces the secret while another user presents the old one:
/// either came first, and the other is then refused, so exactly one of them
/// gets the endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_move_rests_on_a_secret_replaced_meanwhile() {
    let server = RhypeServer::start();
    let db = db(&server);
    for round in 0..4 {
        race(|i| {
            let (db, n) = (db.clone(), round * RACERS + i);
            async move {
                assert!(bind(db.clone(), n, format!("bob{i}"), OTHER).await);
                let (kept, taken) = tokio::join!(
                    tokio::spawn(bind(db.clone(), n, format!("bob{i}"), THIRD)),
                    tokio::spawn(bind(db.clone(), n, format!("carol{i}"), OTHER)),
                );
                let (kept, taken) = (kept.unwrap(), taken.unwrap());
                assert!(kept != taken, "kept {kept}, taken {taken}");
                let (owner, auth) = match kept {
                    true => (format!("bob{i}"), THIRD),
                    false => (format!("carol{i}"), OTHER),
                };
                let row = stored(&db, n).await;
                assert_eq!(row.owner, user(&owner).to_string());
                let (_, keys) = row.target().unwrap();
                assert_eq!(keys.encoded().1, recipient(auth).encoded().1);
            }
        })
        .await;
    }
}

/// Users racing for an endpoint nobody has, each with their own secret: one
/// gets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_endpoint_is_one_user_s() {
    let server = RhypeServer::start();
    let db = db(&server);
    for n in 0..4 {
        let won = race(|i| {
            let auth = [i as u8; 16];
            bind(db.clone(), n, format!("user{i}"), auth)
        })
        .await;
        let winners: Vec<usize> = (0..RACERS).filter(|i| won[*i]).collect();
        assert_eq!(winners.len(), 1, "{winners:?}");
        let row = stored(&db, n).await;
        assert_eq!(row.owner, user(&format!("user{}", winners[0])).to_string());
    }
}
