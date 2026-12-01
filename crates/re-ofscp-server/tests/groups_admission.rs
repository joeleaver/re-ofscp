//! Joins racing a change of what admits them (spec §5.6, §5.7;
//! docs/decisions/0019, 0020): the group's policy or an invite's role is
//! changed between the join's first check and its end. The change is made
//! at the moment the new membership is announced, so the race is the same
//! on every run.

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::groups::{Env, Party, call, create_group, env_with_remotes, id, local, request};
use common::harness::send;
use common::invites::{create_invite, rows_of_group, token, uses};
use common::members::{group_with_policy, join_http, roster};
use re_ofscp_server::groups::MembershipListener;
use re_ofscp_types::Actor;
use serde_json::{Value, json};

/// Sends one request as soon as any membership changes, and waits for its
/// answer before the join that made the change goes on. (Real listeners
/// must not block; this one stands in for another process's write. It runs
/// on the join's own task, where `block_in_place` needs the multi-threaded
/// runtime every test using this asks for: on a current-thread one it would
/// panic, failing the test. It cannot deadlock: no lock of its own is held
/// across the request.)
struct Meanwhile {
    app: Router,
    request: Mutex<Option<Request<Body>>>,
}

impl MembershipListener for Meanwhile {
    fn membership_changed(&self, _group_id: &str, _actor: &Actor) {
        let Some(req) = self.request.lock().unwrap().take() else {
            return;
        };
        let app = self.app.clone();
        tokio::task::block_in_place(|| {
            let (s, body, _, _) =
                tokio::runtime::Handle::current().block_on(async move { send(&app, req).await });
            assert_eq!(s, StatusCode::OK, "{body}");
        });
    }
}

/// PATCH `g` as `owner` when the next membership is announced.
fn meanwhile(env: &Env, owner: &Party, g: &str, patch: &Value) -> Arc<Meanwhile> {
    let path = format!("/api/groups/{g}");
    let listener = Arc::new(Meanwhile {
        app: env.app.clone(),
        request: Mutex::new(Some(request(Some(owner), "PATCH", &path, Some(patch)))),
    });
    env.state.groups.on_membership(listener.clone());
    listener
}

impl Meanwhile {
    fn happened(&self) -> bool {
        self.request.lock().unwrap().is_none()
    }
}

async fn patch(env: &Env, owner: &Party, g: &str, patch: Value) {
    let path = format!("/api/groups/{g}");
    let (s, b) = call(env, Some(owner), "PATCH", &path, Some(patch)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

fn has(roster: &[(String, String)], who: &Party) -> bool {
    roster.iter().any(|(u, _)| *u == who.actor)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approval_overtaken_by_a_switch_to_invite_only_admits_no_one() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    for switch in [json!({"joinPolicy": "invite"}), json!({"tier": "private"})] {
        let body = group_with_policy("group", "request", json!({}));
        let g = id(&create_group(&env, &olive, body).await);
        let (_, r) = join_http(&env, &bob, &g, None).await;
        let path = format!("/api/groups/{g}/requests/{}/approve", id(&r));
        let racing = meanwhile(&env, &olive, &g, &switch);
        let (s, p) = call(&env, Some(&olive), "POST", &path, None).await;
        assert!(racing.happened());
        assert_eq!(s, StatusCode::CONFLICT, "{switch}: {p}");
        assert!(!has(&roster(&env, &olive, &g).await, &bob), "{switch}");

        // The request is kept, and approvable again under `request`.
        let list = format!("/api/groups/{g}/requests");
        let (_, page) = call(&env, Some(&olive), "GET", &list, None).await;
        assert_eq!(page["items"], json!([r]), "{switch}");
        let back = json!({"joinPolicy": "request", "tier": "group"});
        patch(&env, &olive, &g, back).await;
        let (s, m) = call(&env, Some(&olive), "POST", &path, None).await;
        assert_eq!(s, StatusCode::OK, "{m}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_join_overtaken_by_a_switch_admits_no_one() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    for (policy, want) in [
        ("invite", StatusCode::FORBIDDEN),
        ("request", StatusCode::CONFLICT),
    ] {
        let body = group_with_policy("group", "open", json!({}));
        let g = id(&create_group(&env, &olive, body).await);
        let racing = meanwhile(&env, &olive, &g, &json!({"joinPolicy": policy}));
        let (s, p) = join_http(&env, &bob, &g, None).await;
        assert!(racing.happened());
        assert_eq!(s, want, "{policy}: {p}");
        assert!(!has(&roster(&env, &olive, &g).await, &bob), "{policy}");
    }
}

async fn editor_group(env: &Env, owner: &Party) -> String {
    let extra = json!({"roles": [{"name": "editor"}]});
    id(&create_group(env, owner, group_with_policy("private", "invite", extra)).await)
}

/// Redeem `inv` as `bob`: `403`, no membership, no use consumed.
async fn refused(env: &Env, olive: &Party, bob: &Party, g: &str, inv: &Value) {
    let path = format!("/api/invites/{}/redeem", token(inv));
    let (s, p) = call(env, Some(bob), "POST", &path, Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    assert!(!has(&roster(env, olive, g).await, bob));
    assert_eq!(uses(env, olive, g, &id(inv)).await, 0);
    assert_eq!(rows_of_group(env, "GroupInviteUse", g).await, 0);
}

#[tokio::test]
async fn an_invite_whose_role_was_dropped_admits_no_one_and_uses_nothing() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = editor_group(&env, &olive).await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    patch(&env, &olive, &g, json!({"roles": []})).await;
    refused(&env, &olive, &bob, &g, &inv).await;
    // The role back, the one use is still there to take.
    patch(&env, &olive, &g, json!({"roles": [{"name": "editor"}]})).await;
    let path = format!("/api/invites/{}/redeem", token(&inv));
    let (s, p) = call(&env, Some(&bob), "POST", &path, Some(json!({}))).await;
    assert_eq!((s, &p["role"]), (StatusCode::OK, &json!("editor")), "{p}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_dropped_during_a_redemption_leaves_no_member_holding_it() {
    let env = env_with_remotes(&[]).await;
    let (olive, bob) = (local(&env, "olive").await, local(&env, "bob").await);
    let g = editor_group(&env, &olive).await;
    let terms = json!({"role": "editor", "maxUses": 1});
    let inv = create_invite(&env, &olive, &g, terms).await;
    let racing = meanwhile(&env, &olive, &g, &json!({"roles": []}));
    refused(&env, &olive, &bob, &g, &inv).await;
    assert!(racing.happened());
}
