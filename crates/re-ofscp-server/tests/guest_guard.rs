//! Guest writes guarded in their own transaction (docs/decisions/0040),
//! end to end: a write still in transit when its guest's re-keying starts
//! is refused, one committed before is moved by the single pass, a DM
//! write into a conversation with a guest being re-keyed is refused, two
//! upgrades in each other's way both finish, a privacy list naming an
//! upgraded guest stores the account it became, and a refusal answers
//! `503` with `Retry-After`.

mod common;

use axum::http::StatusCode;
use common::gated::Gated;
use common::groups::{Env, call, request};
use common::harness::send;
use common::upgrade::{
    PASSWORD, account, guest_of, handle_of, merge, react, reactions, say, setup, stage,
};
use re_ofscp_server::accounts::store::status;
use re_ofscp_server::db::{DbError, Ql};
use re_ofscp_server::messages::log::{self, LogState};
use re_ofscp_server::messages::{Created, Draft, MessageError, Scope, validate};
use re_ofscp_server::upgrade::{RESUME_AFTER_SECS, Upgrades, tombstone};
use re_ofscp_types::Actor;
use re_ofscp_types::wire::MessageCreate;
use serde_json::{Value, json};

/// Move `guest`'s status to `to`, as the upgrade's stage 4 does.
async fn set_status(env: &Env, guest: &str, to: &'static str) {
    let q = Ql::new("User.filter(.handle == ")
        .str(guest)
        .raw(").update({ status: ")
        .str(to)
        .raw(" })");
    env.state.db.execute(&q).await.unwrap();
}

/// `who`'s privacy settings after a `PUT` of `body`, which must succeed.
async fn put_privacy(env: &Env, who: &common::groups::Party, body: Value) -> Value {
    let (s, v) = call(env, Some(who), "PUT", "/api/me/privacy", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

#[tokio::test]
async fn a_write_still_in_transit_when_re_keying_starts_is_refused() {
    let (env, alice, chan, guest) = setup().await;
    let _bob = account(&env, "bob").await;
    let m = say(&env, &alice, &chan, "hello", None).await;
    // A second process, whose guest reaction is held on its way to the
    // database, past the guard's lookup.
    let mut gated = Gated::new(&env, "Reaction.create").await;
    let (_state, app) = gated.provider(&env).await;
    let req = request(Some(&guest), "PUT", &chan.reaction(&m, "like"), None);
    let reaction = tokio::spawn(async move { send(&app, req).await });
    let held = gated.held().await;
    // The whole upgrade runs meanwhile.
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let merged = tombstone::find(&env.state.db, handle_of(&guest)).await;
    assert!(matches!(merged, Ok(Some(_))), "{merged:?}");
    drop(held);
    let (s, body, _, retry) = reaction.await.unwrap();
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(retry.as_deref(), Some("1"));
    // Nothing was stored, under either name.
    assert!(reactions(&env, &chan, &m).await.is_empty());
}

#[tokio::test]
async fn a_write_committed_before_re_keying_is_moved_by_the_single_pass() {
    let (env, alice, chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let m = say(&env, &alice, &chan, "hello", None).await;
    react(&env, &guest, &chan, &m, "like").await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(
        reactions(&env, &chan, &m).await,
        [(bob.actor.clone(), "like".to_owned())]
    );
}

#[tokio::test]
async fn a_dm_write_into_a_conversation_being_re_keyed_is_refused() {
    let (env, _alice, _chan, guest) = setup().await;
    let carol = account(&env, "carol").await;
    let g = Actor::parse_canonical(&guest.actor).unwrap();
    let c = Actor::parse_canonical(&carol.actor).unwrap();
    let dm = Scope::dm(ofscp_core::dm_id(&g, &c));
    set_status(&env, handle_of(&guest), status::REKEYING).await;
    // Carol writes; the guest's name is nowhere in the write, only its
    // conversation's `dmId`, so the DM layer guards it on both.
    let body = json!({"content": {"mime": "text/plain", "text": "hi"}});
    let head = validate::head(&body).unwrap();
    let req: MessageCreate = serde_json::from_value(body).unwrap();
    let doc = validate::new_doc(&head.kind, &req, Vec::new()).unwrap();
    let draft = Draft {
        actor: &c,
        kind: &head.kind,
        client_message_id: None,
        parent: None,
        doc: &doc,
    };
    let guarded = [g.to_string(), c.to_string()];
    let written = env
        .state
        .messages
        .in_scope_guarded(&dm, &guarded)
        .create(&draft, None)
        .await;
    assert!(
        matches!(&written, Err(MessageError::Db(DbError::GuestUpgrading(h))) if h == handle_of(&guest)),
        "{written:?}"
    );
    // Not even the conversation's log was made under the old `dmId`.
    let state = log::read(&env.state.db, dm.log_key()).await.unwrap();
    assert!(matches!(state, LogState::Absent), "{state:?}");
    // Once the guest is only frozen again, the same write lands.
    set_status(&env, handle_of(&guest), status::UPGRADING).await;
    let written = env
        .state
        .messages
        .in_scope_guarded(&dm, &guarded)
        .create(&draft, None)
        .await;
    assert!(matches!(written, Ok(Created::New(_))), "{written:?}");
}

#[tokio::test]
async fn two_guests_upgraded_at_once_with_a_block_between_them_both_finish() {
    let (env, alice, _chan, one) = setup().await;
    let (_chan2, two) = guest_of(&env, &alice).await;
    let _bob = account(&env, "bob").await;
    let _carol = account(&env, "carol").await;
    common::dms::block_of(&env, &one, &two).await;
    common::dms::block_of(&env, &two, &one).await;
    let (a, b) = tokio::join!(
        merge(&env, &one, "bob", PASSWORD),
        merge(&env, &two, "carol", PASSWORD),
    );
    // Re-keying is serialized (decision 0040): the first to take the lease
    // finishes, and the second waits at the lease while that pass runs.
    // Whether the second finishes too or answers `503` (to be finished by
    // the sweeper) depends on whether the pass fits its wait, about 3
    // seconds, which depends on the machine's load; the lease's own tests
    // (tests/guest_guard_lease.rs) pin down each outcome.
    for (s, p) in [&a, &b] {
        assert!(
            *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE,
            "{s} {p}"
        );
    }
    assert!(
        a.0 == StatusCode::OK || b.0 == StatusCode::OK,
        "neither finished: {a:?} {b:?}"
    );
    let later = env.state.verifier.now() + RESUME_AFTER_SECS + 1;
    for _ in 0..3 {
        if stage(&env, handle_of(&one)).await.is_none()
            && stage(&env, handle_of(&two)).await.is_none()
        {
            break;
        }
        Upgrades::resume_stale(&env.state, later).await.unwrap();
    }
    for (guest, target) in [(&one, "bob"), (&two, "carol")] {
        assert_eq!(stage(&env, handle_of(guest)).await, None);
        let t = tombstone::find(&env.state.db, handle_of(guest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(t.target, target);
    }
    assert_eq!(
        common::upgrade::lease_holder(&env).await,
        Some(String::new())
    );
}

#[tokio::test]
async fn a_privacy_list_naming_an_upgraded_guest_stores_its_target() {
    let (env, alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let v = put_privacy(&env, &alice, json!({"allowList": [guest.actor]})).await;
    assert_eq!(v["allowList"], json!([bob.actor]));
    // Denying the guest denies bob, and a deny wins over the allow.
    let v = put_privacy(&env, &alice, json!({"denyList": [guest.actor]})).await;
    assert_eq!(v["denyList"], json!([bob.actor]));
    assert_eq!(v["allowList"], json!([]));
}

#[tokio::test]
async fn a_request_refused_mid_upgrade_answers_503_with_retry_after() {
    let (env, alice, _chan, guest) = setup().await;
    set_status(&env, handle_of(&guest), status::REKEYING).await;
    let body = json!({"allowList": [guest.actor]});
    let req = request(Some(&alice), "PUT", "/api/me/privacy", Some(&body));
    let (s, problem, _, retry) = send(&env.app, req).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(retry.as_deref(), Some("1"));
    // Nothing was stored.
    let (_, v) = call(&env, Some(&alice), "GET", "/api/me/privacy", None).await;
    assert_eq!(v["allowList"], json!([]));
}
