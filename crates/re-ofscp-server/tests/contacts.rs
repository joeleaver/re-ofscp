//! Contacts on the local endpoints (spec §6.7; docs/decisions/0030; spec
//! Q108–Q111; security requirement 1), on a real rhypedb-server:
//! `GET`/`POST /api/me/contacts`, `POST /api/me/contacts/{userRef}/accept`
//! and `DELETE /api/me/contacts/{userRef}`, and the `contacts` tier they
//! back (§6.1).

mod common;

use axum::http::StatusCode;
use common::contacts::{CONTACTS, accept, ask, entry, list, presence, remove, states, status_for};
use common::groups::{call, env_with_remotes, local, remote};
use common::my_groups::segment;
use common::ws::denying;
use re_ofscp_server::discovery::DM_CONSENT;
use re_ofscp_types::Authority;
use serde_json::{Value, json};

fn assert_problem(status: StatusCode, body: &Value, want: StatusCode, code: &str) {
    assert_eq!(status, want, "{body}");
    assert_eq!(body["errorCode"], code, "{body}");
}

#[tokio::test]
async fn remote_and_unsigned_callers_are_refused_on_every_local_route() {
    let carol = remote("carol", "b.example");
    let env = env_with_remotes(&[&carol]).await;
    local(&env, "alice").await;
    let one = format!("{CONTACTS}/alice");
    let accept = format!("{CONTACTS}/alice/accept");
    for (method, path, body) in [
        ("GET", CONTACTS, None),
        (
            "POST",
            CONTACTS,
            Some(json!({"user": "alice@providera.com"})),
        ),
        ("POST", accept.as_str(), None),
        ("DELETE", one.as_str(), None),
        ("GET", "/api/me/blocks", None),
        ("PUT", "/api/me/blocks/alice", None),
        ("DELETE", "/api/me/blocks/alice", None),
        ("GET", "/api/me/dm-settings", None),
        (
            "PUT",
            "/api/me/dm-settings",
            Some(json!({"allow": "nobody", "others": "refuse"})),
        ),
    ]
    .into_iter()
    // The DM-settings routes are mounted only while DM consent is served.
    .filter(|(_, path, _)| DM_CONSENT || !path.starts_with("/api/me/dm-settings"))
    {
        let (s, b) = call(&env, Some(&carol), method, path, body.clone()).await;
        assert_problem(s, &b, StatusCode::FORBIDDEN, "forbidden");
        let (s, b) = call(&env, None, method, path, body).await;
        assert_problem(s, &b, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let store = re_ofscp_server::contacts::store::PairStore::new(env.state.db.clone());
    assert!(store.of(&carol.id(), 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn request_accept_remove_between_two_local_users() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;

    let (s, c) = ask(&env, &alice, "bob@providera.com").await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(
        c,
        json!({
            "user": "bob@providera.com",
            "state": "pending",
            "direction": "outgoing",
            "createdAt": "2026-01-01T12:00:00Z",
            "updatedAt": "2026-01-01T12:00:00Z",
            "metadata": [],
        })
    );
    // Asking again changes nothing: 200 with the same entry.
    let (s, again) = ask(&env, &alice, "bob@providera.com").await;
    assert_eq!((s, &again), (StatusCode::OK, &c));
    assert_eq!(
        states(&env, &alice).await,
        [entry("bob@providera.com", "pending", "outgoing")]
    );
    assert_eq!(
        states(&env, &bob).await,
        [entry("alice@providera.com", "pending", "incoming")]
    );

    // Alice cannot accept her own request (requirement 4): 404, unchanged.
    let (s, b) = accept(&env, &alice, "bob").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert_eq!(
        states(&env, &bob).await,
        [entry("alice@providera.com", "pending", "incoming")]
    );

    // Bob accepts, naming alice by her user URI.
    let (s, c) = accept(&env, &bob, "https://providera.com/api/users/alice").await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["user"], "alice@providera.com");
    assert_eq!(c["state"], "accepted");
    assert!(c.get("direction").is_none(), "{c}");
    assert_eq!(
        states(&env, &alice).await,
        [entry("bob@providera.com", "accepted", "-")]
    );
    // Accepting again is 404: there is no incoming request left.
    let (s, b) = accept(&env, &bob, "alice").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    // A request on an accepted pair is never a downgrade (spec Q108–Q111).
    let (s, c) = ask(&env, &bob, "alice@providera.com").await;
    assert_eq!((s, c["state"].as_str()), (StatusCode::OK, Some("accepted")));
    assert_eq!(
        states(&env, &bob).await,
        [entry("alice@providera.com", "accepted", "-")]
    );

    // Either side removes it for both; removing again is still 204.
    assert_eq!(
        remove(&env, &bob, "alice@providera.com").await,
        StatusCode::NO_CONTENT
    );
    assert!(list(&env, &alice).await.is_empty());
    assert!(list(&env, &bob).await.is_empty());
    assert_eq!(remove(&env, &bob, "alice").await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn crossed_requests_are_an_acceptance() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    assert_eq!(
        ask(&env, &alice, "bob@providera.com").await.0,
        StatusCode::CREATED
    );
    let (s, c) = ask(&env, &bob, "alice@providera.com").await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["state"], "accepted");
    assert_eq!(
        states(&env, &alice).await,
        [entry("bob@providera.com", "accepted", "-")]
    );
}

#[tokio::test]
async fn declining_and_cancelling_are_removals() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    // Bob declines alice's request.
    ask(&env, &alice, "bob@providera.com").await;
    assert_eq!(remove(&env, &bob, "alice").await, StatusCode::NO_CONTENT);
    assert!(list(&env, &alice).await.is_empty());
    // Alice cancels a new one; bob then has nothing to accept.
    assert_eq!(
        ask(&env, &alice, "bob@providera.com").await.0,
        StatusCode::CREATED
    );
    assert_eq!(remove(&env, &alice, "bob").await, StatusCode::NO_CONTENT);
    let (s, b) = accept(&env, &bob, "alice").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn malformed_requests_are_400_and_unknown_users_404() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    for body in [
        json!({}),
        json!({"user": 1}),
        json!({"user": "bob"}),
        json!({"user": "bob@B.example"}),
        json!({"user": "https://b.example/api/users/bob"}),
        json!({"user": "alice@providera.com"}),
        json!([]),
    ] {
        let (s, b) = call(&env, Some(&alice), "POST", CONTACTS, Some(body.clone())).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    for user_ref in ["Bob", "bob@", "https://b.example/api/users/bob/x"] {
        let (s, b) = accept(&env, &alice, user_ref).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
        let path = format!("{CONTACTS}/{}", segment(user_ref));
        let (s, b) = call(&env, Some(&alice), "DELETE", &path, None).await;
        assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    }
    // A local user who does not exist (or is not active) is no one to ask.
    let (s, b) = ask(&env, &alice, "nobody@providera.com").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    let (s, b) = ask(&env, &alice, "guest_1@providera.com").await;
    assert_problem(s, &b, StatusCode::NOT_FOUND, "not_found");
    assert!(list(&env, &alice).await.is_empty());
}

#[tokio::test]
async fn remote_users_are_asked_unless_their_provider_is_denied() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let (s, c) = ask(&env, &alice, "bob@b.example").await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(c["direction"], "outgoing");

    let policy = env.state.federation.policy();
    policy.install(denying(&Authority::parse_canonical("b.example").unwrap()));
    let (s, b) = ask(&env, &alice, "carol@b.example").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "federation_denied");
    // The 400 checks come first, whatever the policy.
    let body = json!({"user": "carol@B.example"});
    let (s, b) = call(&env, Some(&alice), "POST", CONTACTS, Some(body)).await;
    assert_problem(s, &b, StatusCode::BAD_REQUEST, "bad_request");
    // Accepting from a denied provider is refused too; the list still
    // shows the existing request, and it can always be removed.
    let (s, b) = accept(&env, &alice, "bob@b.example").await;
    assert_problem(s, &b, StatusCode::FORBIDDEN, "federation_denied");
    assert_eq!(
        states(&env, &alice).await,
        [entry("bob@b.example", "pending", "outgoing")]
    );
    assert_eq!(
        remove(&env, &alice, "bob@b.example").await,
        StatusCode::NO_CONTENT
    );
    assert!(list(&env, &alice).await.is_empty());
}

#[tokio::test]
async fn the_contacts_tier_admits_only_accepted_contacts() {
    let env = env_with_remotes(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let carol = local(&env, "carol").await;
    status_for(&env, &alice, "contacts").await;
    let hidden = json!({"availability": "offline", "metadata": []});

    assert_eq!(presence(&env, &bob, "alice").await, hidden);
    // Pending is not enough, in either direction.
    ask(&env, &bob, "alice@providera.com").await;
    assert_eq!(presence(&env, &bob, "alice").await, hidden);
    accept(&env, &alice, "bob").await;
    let seen = presence(&env, &bob, "alice").await;
    assert_eq!(seen["status"], "here", "{seen}");
    // Only the pair: carol still sees nothing.
    assert_eq!(presence(&env, &carol, "alice").await, hidden);
    // Removed: hidden again.
    remove(&env, &alice, "bob").await;
    assert_eq!(presence(&env, &bob, "alice").await, hidden);
}
