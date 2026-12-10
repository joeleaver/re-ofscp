//! Which uploads a message may carry (§5.8 *Remote uploads*, *Checks on
//! attachments in a message*, *Revocation*): an upload made for another
//! provider is refused `400` in every message this provider would store
//! (a channel post or edit, a DM or its edit), and a pending local upload
//! stays postable for its whole day.

mod common;

use axum::http::StatusCode;
use common::dms::{Target, WRITE_PREFIXES, consent, dm, problem};
use common::groups::{Party, local};
use common::media::{PNG_2X3, file, media_env, text, upload};
use common::media_refs::{HOUR, carrying, holders, id, png, row, served, sweep_at, text_file};
use common::messages::{assert_problem, call, post, public_channel};
use serde_json::{Value, json};

/// A 2×3 PNG uploaded by `by` for posting on `target`.
async fn png_for(env: &common::accounts::Env, by: &Party, target: &str) -> Value {
    let (s, att) = upload(
        env,
        Some(by),
        &[
            file("file", "elsewhere.png", "image/png", PNG_2X3),
            text("target", target),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{att}");
    att
}

/// A DM body to `to` with client id `cid`, carrying `attachments`.
fn dm_carrying(cid: &str, to: &Party, attachments: &[&Value]) -> Value {
    let mut b = carrying(attachments);
    b["clientMessageId"] = json!(cid);
    b["to"] = json!(to.actor);
    b
}

#[tokio::test]
async fn a_channel_message_or_its_edit_carrying_a_remote_upload_is_400() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let remote = png_for(&env, &alice, "providerb.com").await;
    let mine = text_file(&env, &alice).await;

    // Alone, or beside a local upload of hers: 400, and nothing claimed.
    for atts in [vec![&remote], vec![&mine, &remote]] {
        let (s, p) = call(
            &env,
            Some(&alice),
            "POST",
            &chan.messages(),
            Some(carrying(&atts)),
        )
        .await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }

    // An edit that adds it is refused the same, and changes nothing.
    let m = post(&env, &alice, &chan, carrying(&[&mine])).await;
    let (s, p) = call(
        &env,
        Some(&alice),
        "PATCH",
        &chan.message(id(&m)),
        Some(carrying(&[&mine, &remote])),
    )
    .await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
    let (s, now) = call(&env, None, "GET", &chan.message(id(&m)), None).await;
    assert_eq!(s, StatusCode::OK, "{now}");
    assert_eq!(now["attachments"], json!([mine]), "{now}");
    assert!(holders(&env, id(&remote)).await.is_empty());
    assert_eq!(row(&env, id(&remote)).await.unwrap().claims, 0);
}

#[tokio::test]
async fn a_dm_or_its_edit_carrying_a_remote_upload_is_400() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let ab = dm(&alice, &bob);
    // Made for another provider, though bob is on this one.
    let remote = png_for(&env, &alice, "providerb.com").await;
    let mine = text_file(&env, &alice).await;
    let path = format!("/api/federation/dms/{ab}/messages");

    let (s, p) = common::groups::call(
        &env,
        Some(&alice),
        "POST",
        &path,
        Some(dm_carrying("r1", &bob, &[&remote])),
    )
    .await;
    problem(&(s, p), StatusCode::BAD_REQUEST, "bad_request");

    // A DM carrying her local upload is stored; an edit resending it
    // beside the remote one is refused on either write path.
    let (s, m) = common::groups::call(
        &env,
        Some(&alice),
        "POST",
        &path,
        Some(dm_carrying("r2", &bob, &[&mine])),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(consent(&env, &bob, &ab, "accept").await.0, StatusCode::OK);
    for prefix in WRITE_PREFIXES {
        let at = Target {
            prefix,
            dm_id: &ab,
            message: id(&m),
        };
        let edit = at
            .call(&env, &alice, "PATCH", "", Some(carrying(&[&mine, &remote])))
            .await;
        problem(&edit, StatusCode::BAD_REQUEST, "bad_request");
    }
    assert!(holders(&env, id(&remote)).await.is_empty());
    assert_eq!(row(&env, id(&remote)).await.unwrap().claims, 0);
}

#[tokio::test]
async fn a_pending_upload_is_postable_through_its_whole_day() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "a.png").await;

    // A minute before its day is out, a sweep has left it, and a message
    // may still carry it.
    let swept = sweep_at(&env, 24 * HOUR - 60).await;
    assert_eq!(swept.removed, 0);
    assert!(served(&env, &att).await);
    let (s, m) = call(
        &env,
        Some(&alice),
        "POST",
        &chan.messages(),
        Some(carrying(&[&att])),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(m["attachments"], json!([att]), "{m}");
    assert_eq!(holders(&env, id(&att)).await, [format!("m {}", id(&m))]);
}
