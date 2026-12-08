//! Guest claim and merge (§4.8.1; docs/decisions/0029, 0032) of the
//! guest's uploads and the bytes they are charged, on a real
//! rhypedb-server. The rows are written straight through the media
//! module's own store, so no object store is needed.

mod common;

use axum::http::StatusCode;
use common::groups::{Env, Party};
use common::harness::SIGNED_AT;
use common::upgrade::{PASSWORD, account, account_invite, claim, guest_of, merge, setup};
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::rows::{Charge, MediaRows, NewUpload};
use serde::Deserialize;
use serde_json::json;

fn rows(env: &Env) -> MediaRows {
    MediaRows::new(env.state.db.clone())
}

/// An upload `id` of `bytes` by `by`, charged to them as an upload is.
async fn upload(env: &Env, by: &str, id: &str, bytes: u64) {
    let r = rows(env);
    assert_eq!(
        r.charge(by, bytes, u64::MAX).await.unwrap(),
        Charge::Charged
    );
    r.create_upload(&NewUpload {
        upload_id: id,
        uploader: by,
        target: "providera.com",
        local: true,
        doc: "{}",
        bytes,
        sweep_at: 0,
        created_at: SIGNED_AT.unix_timestamp(),
    })
    .await
    .unwrap();
}

#[derive(Deserialize)]
struct UploadRow {
    upload_id: String,
}

/// The ids of `by`'s uploads, sorted.
async fn uploads_of(env: &Env, by: &str) -> Vec<String> {
    let q = Ql::new("Upload.filter(.uploader == ").str(by).raw(")");
    let mut v: Vec<String> = env
        .state
        .db
        .fetch::<UploadRow>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.data.upload_id)
        .collect();
    v.sort();
    v
}

async fn usage(env: &Env, owner: &Party) -> Option<i64> {
    rows(env).usage(&owner.actor).await.unwrap()
}

#[tokio::test]
async fn a_merge_adds_the_guests_uploads_and_bytes_to_the_targets() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    upload(&env, &guest.actor, "upl_g1", 300).await;
    upload(&env, &guest.actor, "upl_g2", 200).await;
    upload(&env, &bob.actor, "upl_b1", 1000).await;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    assert_eq!(
        uploads_of(&env, &bob.actor).await,
        ["upl_b1", "upl_g1", "upl_g2"]
    );
    assert!(uploads_of(&env, &guest.actor).await.is_empty());
    assert_eq!(usage(&env, &bob).await, Some(1500));
    assert_eq!(usage(&env, &guest).await, None);
}

#[tokio::test]
async fn a_merge_into_a_target_with_no_uploads_renames_the_usage() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    upload(&env, &guest.actor, "upl_g1", 300).await;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    assert_eq!(uploads_of(&env, &bob.actor).await, ["upl_g1"]);
    assert_eq!(usage(&env, &bob).await, Some(300));
    assert_eq!(usage(&env, &guest).await, None);
}

#[tokio::test]
async fn a_claim_makes_the_guests_uploads_and_bytes_the_new_accounts() {
    let (env, alice, _chan, _guest) = setup().await;
    let (_chan, other) = guest_of(&env, &alice).await;
    upload(&env, &other.actor, "upl_o1", 700).await;

    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, p) = claim(&env, &other, body).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    let ada = "ada@providera.com";
    assert_eq!(uploads_of(&env, ada).await, ["upl_o1"]);
    assert!(uploads_of(&env, &other.actor).await.is_empty());
    assert_eq!(rows(&env).usage(ada).await.unwrap(), Some(700));
    assert_eq!(usage(&env, &other).await, None);
}
