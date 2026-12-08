//! Guest claim and merge (§4.8.1; docs/decisions/0029, 0032) of the
//! guest's uploads and the bytes they are charged, on a real
//! rhypedb-server. The rows are written straight through the media
//! module's own store, so no object store is needed, except for the
//! avatar's references, which are uploaded and swept for real.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::accounts::EnvOptions;
use common::groups::{Env, Party};
use common::harness::SIGNED_AT;
use common::media_refs::{HOUR, holders, id, png, removed, served, sweep_at};
use common::messages;
use common::upgrade::{
    PASSWORD, account, account_invite, claim, guest_of, merge, setup, setup_with,
};
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::rows::{Charge, MediaRows, NewUpload};
use re_ofscp_server::media::store::MemoryStore;
use re_ofscp_server::upgrade::record::Kind;
use re_ofscp_server::upgrade::rekey::{Rekey, registry};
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
async fn recounts_while_a_merge_is_cut_short_never_leave_the_target_uncharged() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    upload(&env, &guest.actor, "upl_g1", 300).await;
    upload(&env, &guest.actor, "upl_g2", 200).await;
    upload(&env, &bob.actor, "upl_b1", 1000).await;
    upload(&env, &bob.actor, "upl_b2", 50).await;
    let r = rows(&env);

    // The merge's media step dies after moving the uploads…
    r.move_uploads(&guest.actor, &bob.actor).await.unwrap();
    // …and meanwhile one of bob's own uploads is swept (bob recounted),
    // and one the guest uploaded is swept by a pass that read it while
    // it was still the guest's (the guest recounted).
    r.delete_upload("upl_b2").await.unwrap();
    r.recount(&bob.actor).await.unwrap();
    r.delete_upload("upl_g2").await.unwrap();
    r.recount(&guest.actor).await.unwrap();
    // bob's recount came before upl_g2 went: over-counted, the safe side.
    assert_eq!(usage(&env, &bob).await, Some(1500));
    assert_eq!(usage(&env, &guest).await, Some(0));

    // The rerun charges bob for exactly what he owns, once, and leaves
    // the guest nothing.
    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(uploads_of(&env, &bob.actor).await, ["upl_b1", "upl_g1"]);
    assert_eq!(usage(&env, &bob).await, Some(1300));
    assert_eq!(usage(&env, &guest).await, None);

    // Settling again (a step rerun after it finished) changes nothing.
    r.settle_moved_usage(&guest.actor, &bob.actor)
        .await
        .unwrap();
    assert_eq!(usage(&env, &bob).await, Some(1300));
    assert_eq!(usage(&env, &guest).await, None);
}

/// One run of the registry's media step (`Upload`, `MediaUsage`,
/// `UploadUse`) merging `guest` into `target`, as a merge cut short right
/// after it would leave things: without the registry's second pass to
/// settle again.
async fn run_media_step_once(env: &Env, guest: &Party, target: &Party) {
    let step = registry()
        .iter()
        .find(|s| s.tables().contains(&"Upload"))
        .expect("a step re-keying uploads");
    let r = Rekey {
        state: &env.state,
        kind: Kind::Merge,
        guest: guest.id(),
        target: target.id(),
    };
    step.run(&r).await.unwrap();
}

#[tokio::test]
async fn one_run_of_the_media_step_moves_the_uploads_before_settling_usage() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    upload(&env, &guest.actor, "upl_g1", 300).await;
    upload(&env, &guest.actor, "upl_g2", 200).await;
    upload(&env, &bob.actor, "upl_b1", 1000).await;

    // Settling before the move would recount each account from the rows
    // it owned before: bob left short of the guest's 500 bytes, and the
    // guest keeping a usage row for uploads that are no longer its own.
    run_media_step_once(&env, &guest, &bob).await;
    assert_eq!(
        uploads_of(&env, &bob.actor).await,
        ["upl_b1", "upl_g1", "upl_g2"]
    );
    assert_eq!(usage(&env, &bob).await, Some(1500));
    assert_eq!(usage(&env, &guest).await, None);
}

#[tokio::test]
async fn a_merge_cut_short_before_any_recount_is_finished_by_the_rerun() {
    let (env, _alice, _chan, guest) = setup().await;
    let bob = account(&env, "bob").await;
    upload(&env, &guest.actor, "upl_g1", 300).await;
    upload(&env, &bob.actor, "upl_b1", 1000).await;

    // Died after moving the uploads, before charging bob for them.
    rows(&env)
        .move_uploads(&guest.actor, &bob.actor)
        .await
        .unwrap();
    assert_eq!(usage(&env, &bob).await, Some(1000));

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(usage(&env, &bob).await, Some(1300));
    assert_eq!(usage(&env, &guest).await, None);
}

#[tokio::test]
async fn a_merge_into_a_target_with_no_uploads_charges_it_the_guests_bytes() {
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

/// A provider storing media, with alice, her channel and a guest.
async fn media_setup() -> (Env, Party) {
    let opts = EnvOptions {
        media_store: Some(Arc::new(MemoryStore::new())),
        ..Default::default()
    };
    let (env, _alice, _chan, guest) = setup_with(opts, |_| {}).await;
    (env, guest)
}

/// `by` sets their avatar to a PNG they upload.
async fn with_avatar(env: &Env, by: &Party) -> serde_json::Value {
    let img = png(env, by, "me.png").await;
    let body = json!({"avatar": img["url"]});
    let (s, p) = messages::call(env, Some(by), "PATCH", "/api/me/profile", Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    let handle = by.id().handle().to_owned();
    assert_eq!(holders(env, id(&img)).await, [format!("a {handle}")]);
    img
}

#[tokio::test]
async fn a_claimed_account_keeps_the_guests_avatar_upload() {
    let (env, guest) = media_setup().await;
    let img = with_avatar(&env, &guest).await;

    let invite = account_invite(&env).await;
    let body = json!({"handle": "ada", "password": PASSWORD, "inviteToken": invite});
    let (s, p) = claim(&env, &guest, body).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // The use is ada's now, and her avatar holds it past the pending day.
    assert_eq!(holders(&env, id(&img)).await, ["a ada"]);
    sweep_at(&env, 25 * HOUR).await;
    assert!(served(&env, &img).await);
    assert_eq!(holders(&env, id(&img)).await, ["a ada"]);
    let (_, profile) = messages::call(&env, None, "GET", "/api/users/ada/profile", None).await;
    assert_eq!(profile["avatar"], img["url"], "{profile}");
}

#[tokio::test]
async fn a_merged_guests_avatar_upload_is_swept() {
    let (env, guest) = media_setup().await;
    let bob = account(&env, "bob").await;
    let img = with_avatar(&env, &guest).await;

    let (s, p) = merge(&env, &guest, "bob", PASSWORD).await;
    assert_eq!(s, StatusCode::OK, "{p}");

    // bob keeps his own profile, so nothing holds the guest's avatar once
    // the moved use is stale.
    assert_eq!(holders(&env, id(&img)).await, ["a bob"]);
    assert_eq!(sweep_at(&env, 60).await.removed, 0);
    assert_eq!(sweep_at(&env, 11 * 60).await.removed, 1);
    assert!(removed(&env, &img).await);
    assert_eq!(usage(&env, &bob).await, Some(0));
}

#[tokio::test]
async fn a_pending_claims_reservation_holds_what_the_guests_avatar_holds() {
    let (env, guest) = media_setup().await;
    let img = with_avatar(&env, &guest).await;
    let handle = guest.id().handle().to_owned();

    // A claim that has reserved "ada" and moved the guest's avatar use,
    // but not yet finished: ada is still pending, with no avatar of her
    // own.
    let now = SIGNED_AT.unix_timestamp();
    env.state
        .accounts
        .store
        .reserve_claim("ada", "Ada", "not-a-hash", &handle, now)
        .await
        .unwrap();
    rows(&env)
        .move_avatar_uses(&handle, "ada", now)
        .await
        .unwrap();
    assert_eq!(holders(&env, id(&img)).await, ["a ada"]);

    // Swept once the moved use is stale, the reservation holds it through
    // the guest's avatar.
    let swept = sweep_at(&env, 11 * 60).await;
    assert_eq!((swept.visited, swept.removed), (1, 0));
    assert!(served(&env, &img).await);
    assert_eq!(holders(&env, id(&img)).await, ["a ada"]);
}
