//! The federation contacts route (spec §6.7 *Federation*;
//! docs/decisions/0030 *Federation route*; spec Q108–Q111; security
//! requirements 1 and 4), and contacts with guests (§4.8), on a real
//! rhypedb-server. The harness runs one provider, so the flow is tested
//! from this side: a remote user signs to `POST /api/federation/contacts`
//! as their client would.

mod common;

use axum::http::StatusCode;
use common::contacts::{FEDERATION, accept, ask, entry, event, list, states};
use common::groups::{call, env_with_remotes, local, local_guest, remote};
use common::ws::denying;
use re_ofscp_server::contacts::store::PairStore;
use re_ofscp_types::{Actor, Authority};
use serde_json::{Value, json};

const ALICE: &str = "alice@providera.com";
const BOB: &str = "bob@b.example";

fn assert_problem(status: StatusCode, body: &Value, want: StatusCode, code: &str) {
    assert_eq!(status, want, "{body}");
    assert_eq!(body["errorCode"], code, "{body}");
}

#[tokio::test]
async fn a_remote_request_answered_locally() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;

    // A new `request` answers 201 with `to`'s Contact (§6.7 *Answers*).
    let (s, c) = event(&env, &bob, "request", BOB, ALICE).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(c["user"], BOB);
    assert_eq!(c["state"], "pending");
    assert_eq!(c["direction"], "incoming");
    // Repeated: unchanged.
    let (s, again) = event(&env, &bob, "request", BOB, ALICE).await;
    assert_eq!((s, &again), (StatusCode::OK, &c));
    assert_eq!(
        states(&env, &alice).await,
        [entry(BOB, "pending", "incoming")]
    );

    // Bob cannot accept his own request (requirement 4): 404, unchanged.
    let (s, b) = event(&env, &bob, "accept", BOB, ALICE).await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        states(&env, &alice).await,
        [entry(BOB, "pending", "incoming")]
    );

    // Alice accepts here (her client then mirrors `accept` to b.example).
    let (s, c) = accept(&env, &alice, BOB).await;
    assert_eq!((s, c["state"].as_str()), (StatusCode::OK, Some("accepted")));
    // A later `request` never downgrades it.
    let (s, c) = event(&env, &bob, "request", BOB, ALICE).await;
    assert_eq!((s, c["state"].as_str()), (StatusCode::OK, Some("accepted")));

    // `remove` is 204, and again 204 when nothing is left.
    let (s, b) = event(&env, &bob, "remove", BOB, ALICE).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
    assert!(list(&env, &alice).await.is_empty());
    let (s, _) = event(&env, &bob, "remove", BOB, ALICE).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_remote_accept_answers_only_an_outgoing_request() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;

    // No row at all: 404, and nothing is created.
    let (s, b) = event(&env, &bob, "accept", BOB, ALICE).await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert!(list(&env, &alice).await.is_empty());

    // Alice asked bob: his accept is valid.
    assert_eq!(ask(&env, &alice, BOB).await.0, StatusCode::CREATED);
    let (s, c) = event(&env, &bob, "accept", BOB, ALICE).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["user"], BOB);
    assert_eq!(c["state"], "accepted");
    assert!(c.get("direction").is_none(), "{c}");
    assert_eq!(states(&env, &alice).await, [entry(BOB, "accepted", "-")]);
    // Accepting an accepted pair is 404 too, and changes nothing.
    let (s, b) = event(&env, &bob, "accept", BOB, ALICE).await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(states(&env, &alice).await, [entry(BOB, "accepted", "-")]);
}

#[tokio::test]
async fn a_remote_request_crossing_an_outgoing_one_is_an_acceptance() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    assert_eq!(ask(&env, &alice, BOB).await.0, StatusCode::CREATED);
    let (s, c) = event(&env, &bob, "request", BOB, ALICE).await;
    assert_eq!((s, c["state"].as_str()), (StatusCode::OK, Some("accepted")));
    assert_eq!(states(&env, &alice).await, [entry(BOB, "accepted", "-")]);
}

#[tokio::test]
async fn checks_come_in_the_decided_order() {
    let bob = remote("bob", "b.example");
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&bob, &carol]).await;
    let alice = local(&env, "alice").await;

    // 1. A bad body is 400, before anything else.
    for body in [
        json!({}),
        json!({"action": "block", "from": BOB, "to": ALICE}),
        json!({"action": "request", "from": "bob@B.example", "to": ALICE}),
        json!({"action": "request", "from": BOB, "to": "alice"}),
        json!({"action": "request", "from": "carol@b.example"}),
    ] {
        let (s, b) = call(&env, Some(&bob), "POST", FEDERATION, Some(body)).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    // 2. The signer must be `from` (§6.7 MUST).
    let (s, b) = event(&env, &carol, "request", BOB, ALICE).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "forbidden");
    let (s, b) = event(&env, &alice, "accept", BOB, ALICE).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "forbidden");
    // 3. `from` and `to` must differ (§6.7 step 4), before `to` is looked
    // up: a remote `to` equal to `from` is `400`, not `404`.
    let (s, b) = event(&env, &alice, "request", ALICE, ALICE).await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    let (s, b) = event(&env, &bob, "request", BOB, BOB).await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    // 4. `to` must be an active local user (step 5).
    for to in ["dave@providera.com", "alice@b.example", "carol@b.example"] {
        let (s, b) = event(&env, &bob, "request", BOB, to).await;
        assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    }
    assert!(list(&env, &alice).await.is_empty());
    // Unsigned: 401.
    let body = json!({"action": "request", "from": BOB, "to": ALICE});
    let (s, b) = call(&env, None, "POST", FEDERATION, Some(body)).await;
    assert_problem(s, &b, StatusCode::UNAUTHORIZED, "unauthorized");
}

/// §6.7 step 5: a `remove` for a disabled account is still applied, then
/// answered with the same `404` as an unknown one, so the entry does not
/// come back when the account is re-enabled.
#[tokio::test]
async fn a_remove_for_a_disabled_account_is_applied() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    local(&env, "alice").await;
    assert_eq!(
        event(&env, &bob, "request", BOB, ALICE).await.0,
        StatusCode::CREATED
    );
    let user = env.state.accounts.store.find_user("alice").await.unwrap();
    env.state
        .accounts
        .disable_account(&user.unwrap(), 0)
        .await
        .unwrap();
    let (s, gone) = event(&env, &bob, "remove", BOB, ALICE).await;
    assert_problem(s, &gone, StatusCode::NOT_FOUND, "not_found");
    let (s, unknown) = event(&env, &bob, "remove", BOB, "dave@providera.com").await;
    assert_eq!(
        (s, &gone["detail"]),
        (StatusCode::NOT_FOUND, &unknown["detail"])
    );
    // The entry is gone from the store itself.
    let pairs = PairStore::new(env.state.db.clone());
    let a = Actor::parse_canonical(ALICE).unwrap();
    let b = Actor::parse_canonical(BOB).unwrap();
    assert!(pairs.get(&a, &b).await.unwrap().is_none());
}

#[tokio::test]
async fn a_denied_provider_is_refused_before_the_route() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let policy = env.state.federation.policy();
    policy.install(denying(&Authority::parse_canonical("b.example").unwrap()));
    let (s, b) = event(&env, &bob, "request", BOB, ALICE).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "federation_denied");
    assert!(list(&env, &alice).await.is_empty());
}

#[tokio::test]
async fn a_local_from_acts_as_the_local_endpoint() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let (s, c) = event(&env, &alice, "request", ALICE, "bob@providera.com").await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    // The answer is `to`'s view.
    assert_eq!(
        (c["user"].as_str(), c["direction"].as_str()),
        (Some(ALICE), Some("incoming"))
    );
    assert_eq!(
        states(&env, &alice).await,
        [entry("bob@providera.com", "pending", "outgoing")]
    );
    let (s, c) = event(&env, &bob, "accept", "bob@providera.com", ALICE).await;
    assert_eq!((s, c["state"].as_str()), (StatusCode::OK, Some("accepted")));
    assert_eq!(
        states(&env, &alice).await,
        [entry("bob@providera.com", "accepted", "-")]
    );
}

#[tokio::test]
async fn requests_are_rate_limited_per_actor() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    local(&env, "alice").await;
    // The harness clock stands still, so nothing refills.
    let mut statuses = Vec::new();
    for _ in 0..31 {
        statuses.push(event(&env, &bob, "remove", BOB, ALICE).await.0);
    }
    assert!(
        statuses[..30].iter().all(|s| *s == StatusCode::NO_CONTENT),
        "{statuses:?}"
    );
    assert_eq!(statuses[30], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn guests_are_never_federated() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let guest = local_guest(&env).await;
    let alice = local(&env, "alice").await;
    let guest_actor = guest.actor.clone();
    let guest_ref = guest_actor.as_str();

    // A remote party cannot reach a local guest: as if not local.
    let (s, b) = event(&env, &bob, "request", BOB, guest_ref).await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    // A guest cannot ask a remote user.
    let (s, b) = ask(&env, &guest, BOB).await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "forbidden");
    assert!(
        b["detail"].as_str().unwrap().contains("not federated"),
        "{b}"
    );
    assert!(list(&env, &guest).await.is_empty());

    // Between local users, guests are like anyone.
    assert_eq!(ask(&env, &guest, ALICE).await.0, StatusCode::CREATED);
    let (s, c) = accept(&env, &alice, guest_ref).await;
    assert_eq!((s, c["state"].as_str()), (StatusCode::OK, Some("accepted")));
    assert_eq!(states(&env, &guest).await, [entry(ALICE, "accepted", "-")]);
    let (s, b) = common::contacts::block(&env, &guest, ALICE).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert!(list(&env, &guest).await.is_empty());
}

/// §6.7 lifecycle step 2 (spec #64): a local user's `…/accept` naming a
/// remote user promotes their own `outgoing` request, recording an
/// acceptance the remote provider reported (*Delivery* item 3). Towards a
/// user hosted here it stays `404` (requirement 4): this provider holds
/// both sides, so only the other user's own call accepts.
#[tokio::test]
async fn a_local_accept_records_a_remote_acceptance() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let alice = local(&env, "alice").await;
    let carol = local(&env, "carol").await;

    assert_eq!(ask(&env, &alice, BOB).await.0, StatusCode::CREATED);
    let (s, c) = accept(&env, &alice, BOB).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["user"], BOB);
    assert_eq!(c["state"], "accepted");
    assert!(c.get("direction").is_none(), "{c}");
    assert_eq!(states(&env, &alice).await, [entry(BOB, "accepted", "-")]);
    // Nothing is left to accept: 404, unchanged.
    let (s, b) = accept(&env, &alice, BOB).await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(states(&env, &alice).await, [entry(BOB, "accepted", "-")]);
    // No entry at all for a remote user is still 404, and creates none.
    let (s, b) = accept(&env, &alice, "dave@b.example").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");

    // Towards a local user, an outgoing request is not the caller's to
    // accept.
    let carol_ref = "carol@providera.com";
    assert_eq!(ask(&env, &alice, carol_ref).await.0, StatusCode::CREATED);
    let (s, b) = accept(&env, &alice, carol_ref).await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        states(&env, &carol).await,
        [entry(ALICE, "pending", "incoming")]
    );
}

/// A federated `accept` or `remove` whose `to` is a local guest is refused
/// as for a user hosted elsewhere (§4.8, decision 0030 *Guests*): `404`,
/// the same answer as an unknown user, and nothing changes, even for a row
/// that would otherwise be accepted or removed.
#[tokio::test]
async fn a_federated_accept_or_remove_never_reaches_a_guest() {
    let bob = remote("bob", "b.example");
    let env = env_with_remotes(&[&bob]).await;
    let guest = local_guest(&env).await;
    let guest_actor = guest.actor.clone();
    let guest_ref = guest_actor.as_str();
    // A row of the guest asking bob, as no endpoint would make (a guest
    // cannot ask a remote user): the one `accept` would apply to.
    let pairs = PairStore::new(env.state.db.clone());
    let b = Actor::parse_canonical(BOB).unwrap();
    pairs.create(&guest.id(), &b, 0).await.unwrap();
    let pending = [entry(BOB, "pending", "outgoing")];
    assert_eq!(states(&env, &guest).await, pending);

    let (_, unknown) = event(&env, &bob, "accept", BOB, "dave@providera.com").await;
    for action in ["accept", "remove"] {
        let (s, b) = event(&env, &bob, action, BOB, guest_ref).await;
        assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
        assert_eq!(b["detail"], unknown["detail"], "{action}");
        assert_eq!(states(&env, &guest).await, pending, "{action}");
    }
}
