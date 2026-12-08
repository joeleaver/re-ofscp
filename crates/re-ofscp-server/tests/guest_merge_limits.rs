//! The limits on `POST /api/me/merge` (§4.8.1; docs/decisions/0032): a
//! merge checks a password, so it is limited like a login, per address and
//! per guest, before the per-handle lockout. Without them one guest could
//! try a password against thousands of handles, one attempt each, and
//! never meet a handle's lockout.

mod common;

use axum::http::StatusCode;
use common::guests::provision;
use common::invites::{create_invite, token};
use common::upgrade::{PASSWORD, merge, setup};
use serde_json::json;

#[tokio::test]
async fn one_guest_cannot_spray_a_password_across_many_handles() {
    let (env, _alice, _chan, guest) = setup().await;
    // Every handle different, so no handle's lockout is ever met.
    for i in 0..5 {
        let (s, p) = merge(&env, &guest, &format!("nobody{i}"), PASSWORD).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{i}: {p}");
    }
    let (s, p) = merge(&env, &guest, "nobody5", PASSWORD).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{p}");
}

#[tokio::test]
async fn guests_from_one_address_share_its_limit() {
    let (env, alice, chan, _guest) = setup().await;
    let mut guests = Vec::new();
    for _ in 0..4 {
        let invite = create_invite(&env, &alice, &chan.g, json!({"grantsGuest": true})).await;
        guests.push(provision(&env, &token(&invite)).await.0);
    }
    // Each guest stays under its own limit (five), every handle is fresh:
    // only the address's limit can refuse.
    let mut limited = false;
    'guests: for (g, guest) in guests.iter().enumerate() {
        for i in 0..4 {
            let (s, p) = merge(&env, guest, &format!("nobody{g}x{i}"), PASSWORD).await;
            if s == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break 'guests;
            }
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{g} {i}: {p}");
        }
    }
    assert!(
        limited,
        "sixteen attempts from one address were never limited"
    );
}
