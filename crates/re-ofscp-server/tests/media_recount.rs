//! The media usage recount (docs/decisions/0029 *Quota*): lasting drift
//! between an account's `MediaUsage` and its `Upload` rows is corrected,
//! work that is still moving is not.

mod common;

use axum::http::StatusCode;
use common::accounts::Env;
use common::groups::local;
use common::media::{PNG_2X3, file, media_env, upload};
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::Media;
use re_ofscp_server::media::recount::RECOUNT_GRACE_SECS;

/// A time well after the test's uploads (unix seconds).
const T: i64 = 2_000_000_000;

fn media(env: &Env) -> &Media {
    env.state.media.as_deref().unwrap()
}

async fn usage(env: &Env, owner: &str) -> i64 {
    media(env).rows().usage(owner).await.unwrap().unwrap()
}

/// Upload one PNG as `party`; its size is what the account should hold.
async fn uploaded(env: &Env, party: &common::groups::Party) -> i64 {
    let (status, body) = upload(
        env,
        Some(party),
        &[file("file", "a.png", "image/png", PNG_2X3)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    PNG_2X3.len() as i64
}

/// Charge `owner` `bytes` that no upload row stands for, as a removal that
/// deleted its row and died before its recount would.
async fn drift_up(env: &Env, owner: &str, bytes: u64) {
    media(env)
        .rows()
        .charge(owner, bytes, u64::MAX)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_over_count_is_corrected_once_it_has_lasted_the_grace() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let size = uploaded(&env, &alice).await;
    drift_up(&env, &alice.actor, 500).await;

    let first = media(&env).recount_usage(T).await.unwrap();
    assert_eq!((first.visited, first.corrected), (1, 0));
    assert_eq!(usage(&env, &alice.actor).await, size + 500);

    // Not before the grace is up.
    let early = media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS - 1)
        .await
        .unwrap();
    assert_eq!(early.corrected, 0);
    assert_eq!(usage(&env, &alice.actor).await, size + 500);

    let later = media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(later.corrected, 1);
    assert_eq!(usage(&env, &alice.actor).await, size);

    // And then it is left alone.
    let after = media(&env)
        .recount_usage(T + 2 * RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(after.corrected, 0);
    assert_eq!(usage(&env, &alice.actor).await, size);
}

#[tokio::test]
async fn an_under_count_is_corrected_too() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let size = uploaded(&env, &alice).await;
    // Usage left short of the rows, as by an upload whose row exists but
    // whose charge never landed.
    let q = Ql::new("MediaUsage.filter(.owner == ")
        .str(&alice.actor)
        .raw(").update({ bytes: ")
        .int(size - 7)
        .raw(" })");
    env.state.db.write_rows(&q).await.unwrap();
    assert_eq!(usage(&env, &alice.actor).await, size - 7);
    media(&env).recount_usage(T).await.unwrap();
    media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(usage(&env, &alice.actor).await, size);
}

#[tokio::test]
async fn a_difference_that_moves_between_looks_is_left_alone() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let size = uploaded(&env, &alice).await;
    drift_up(&env, &alice.actor, 500).await;
    media(&env).recount_usage(T).await.unwrap();
    // Usage moves again before the second look (a charge landing).
    drift_up(&env, &alice.actor, 100).await;
    let second = media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(second.corrected, 0);
    assert_eq!(usage(&env, &alice.actor).await, size + 600);
    // Once it stays put, the new difference is corrected in turn.
    media(&env)
        .recount_usage(T + 2 * RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(usage(&env, &alice.actor).await, size);
}

#[tokio::test]
async fn usage_with_no_uploads_left_goes_to_zero() {
    let (env, _) = media_env(&[]).await;
    let bob = local(&env, "bob").await;
    drift_up(&env, &bob.actor, 4096).await;
    media(&env).recount_usage(T).await.unwrap();
    media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(usage(&env, &bob.actor).await, 0);
}

#[tokio::test]
async fn every_upload_row_counts_however_many_there_are() {
    let (env, _) = media_env(&[]).await;
    let carol = local(&env, "carol").await;
    // More rows than one page of the sum, in every state.
    let rows: i64 = 1001;
    for i in 0..rows {
        let state = ["live", "storing", "removing"][(i % 3) as usize];
        let q = Ql::new("Upload.create({ upload_id: ")
            .str(&format!("att_{i:05}"))
            .raw(", uploader: ")
            .str(&carol.actor)
            .raw(", target: \"providera.com\", local: true, doc: \"{}\", state: ")
            .str(state)
            .raw(", bytes: 3, sweep_at: 0, created_at: 0 })");
        env.state.db.write_one_object(&q).await.unwrap();
    }
    assert_eq!(
        media(&env)
            .rows()
            .uploaded_bytes(&carol.actor)
            .await
            .unwrap(),
        3 * rows
    );
    drift_up(&env, &carol.actor, 1).await;
    media(&env).recount_usage(T).await.unwrap();
    media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(usage(&env, &carol.actor).await, 3 * rows);
}

#[tokio::test]
async fn the_correction_holds_only_if_usage_is_unchanged() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let size = uploaded(&env, &alice).await;
    let rows = media(&env).rows();
    let held = rows.recounted(&alice.actor, size + 1, 0, T).await.unwrap();
    assert!(!held, "a stale `from` must not hold");
    assert_eq!(usage(&env, &alice.actor).await, size);
    assert!(rows.recounted(&alice.actor, size, size, T).await.unwrap());
}

#[tokio::test]
async fn a_pass_marks_every_account_it_visits() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    uploaded(&env, &alice).await;
    uploaded(&env, &bob).await;
    drift_up(&env, &bob.actor, 3).await;
    let rows = media(&env).rows();
    assert_eq!(rows.usage_due(T, 500).await.unwrap().len(), 2);
    let pass = media(&env).recount_usage(T).await.unwrap();
    assert_eq!(pass.visited, 2);
    assert!(rows.usage_due(T, 500).await.unwrap().is_empty());
    // The next cycle begins at the next pass, and finds them due again.
    assert_eq!(rows.usage_due(T + 1, 500).await.unwrap().len(), 2);
}

#[tokio::test]
async fn an_uploader_with_no_usage_row_is_given_one_and_corrected() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let size = uploaded(&env, &alice).await;
    uploaded(&env, &bob).await;
    // A caller that wrote Upload rows without ever charging.
    let q = Ql::new("MediaUsage.filter(.owner == ")
        .str(&alice.actor)
        .raw(").delete()");
    env.state.db.write_rows(&q).await.unwrap();
    assert_eq!(media(&env).rows().usage(&alice.actor).await.unwrap(), None);

    let pass = media(&env).recount_usage(T).await.unwrap();
    assert_eq!(pass.adopted, 1, "only alice lacked a row");
    assert_eq!(usage(&env, &alice.actor).await, 0, "first look only waits");
    media(&env)
        .recount_usage(T + RECOUNT_GRACE_SECS)
        .await
        .unwrap();
    assert_eq!(usage(&env, &alice.actor).await, size);
}
