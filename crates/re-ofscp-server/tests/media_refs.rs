//! Uploads as message attachments (§5.8): which a local author may attach,
//! the references (`UploadUse`) messages hold, and the sweeper that
//! removes uploads nothing holds (docs/decisions/0029 *Revocation*).
//! Avatars, reaction images and closed channels are in
//! tests/media_refs_holders.rs.

mod common;

use axum::http::StatusCode;
use bytes::Bytes;
use common::groups::local;
use common::media::{PNG_2X3, file, media_env, text, upload};
use common::media_refs::{
    HOUR, at, carrying, holders, id, media, png, removed, row, served, sweep_at, text_file, usage,
};
use common::messages::{assert_problem, call, post, public_channel};
use re_ofscp_server::media::Holder;
use re_ofscp_server::media::rows::{LIVE, NewUpload, REMOVING, STORING};
use re_ofscp_server::media::store::ObjectStore;
use serde_json::json;

#[tokio::test]
async fn a_local_author_attaches_only_their_own_uploads_here() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let bob = local(&env, "bob").await;
    let chan = public_channel(&env, &alice).await;
    let path = chan.messages();

    let mine = png(&env, &alice, "mine.png").await;
    let m = post(&env, &alice, &chan, carrying(&[&mine])).await;
    // The message carries the stored record, and holds the upload.
    assert_eq!(m["attachments"], json!([mine]), "{m}");
    assert_eq!(holders(&env, id(&mine)).await, [format!("m {}", id(&m))]);
    let claimed = row(&env, id(&mine)).await.unwrap();
    assert_eq!(claimed.claims, 1);

    // Someone else's upload, an id nothing was uploaded under, a
    // thumbnail's id, or a record that does not match: 400, and nothing
    // is claimed.
    let theirs = png(&env, &bob, "theirs.png").await;
    let (_, with_thumb) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "clip.bin", "application/x-thing", b"\x00\x01"),
            file("thumbnail", "poster.png", "image/png", PNG_2X3),
        ],
    )
    .await;
    let mut wrong_mime = mine.clone();
    wrong_mime["mime"] = json!("image/gif");
    let mut wrong_size = mine.clone();
    wrong_size["size"] = json!(1);
    let mut unknown = mine.clone();
    unknown["id"] = json!("att_nothing");
    for att in [
        &theirs,
        &with_thumb["thumbnail"],
        &wrong_mime,
        &wrong_size,
        &unknown,
    ] {
        let (s, p) = call(&env, Some(&alice), "POST", &path, Some(carrying(&[att]))).await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
    }
    assert!(holders(&env, id(&theirs)).await.is_empty());
    assert_eq!(row(&env, id(&theirs)).await.unwrap().claims, 0);
}

#[tokio::test]
async fn an_unheld_upload_is_removed_after_a_day() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "a.png").await;
    assert_eq!(usage(&env, &alice.actor).await, PNG_2X3.len() as i64);

    // Not yet due: nothing is visited.
    let swept = sweep_at(&env, 23 * HOUR).await;
    assert_eq!(swept.removed, 0);
    assert!(served(&env, &att).await);

    // Due and held by nothing: its row, objects and charge go.
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!((swept.visited, swept.removed), (1, 1));
    assert!(removed(&env, &att).await);
    assert!(store.keys().is_empty(), "{:?}", store.keys());
    assert_eq!(usage(&env, &alice.actor).await, 0);

    // Its id names nothing now.
    let (s, p) = call(
        &env,
        Some(&alice),
        "POST",
        &chan.messages(),
        Some(carrying(&[&att])),
    )
    .await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
}

#[tokio::test]
async fn sweeping_a_held_upload_keeps_it() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = text_file(&env, &alice).await;
    let m = post(&env, &alice, &chan, carrying(&[&att])).await;

    // Editing what the message says, not its attachments, keeps it held.
    at(&env, 60);
    let body = json!({"content": {"mime": "text/plain", "text": "edited"}});
    let (s, edited) = call(
        &env,
        Some(&alice),
        "PATCH",
        &chan.message(id(&m)),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{edited}");
    assert_eq!(edited["attachments"], json!([att]));

    // Past its pending day, but a message holds it: kept, and not visited
    // again.
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!((swept.visited, swept.removed), (1, 0));
    let kept = row(&env, id(&att)).await.unwrap();
    assert_eq!((kept.state.as_str(), kept.sweep_at), (LIVE, 0));
    assert!(served(&env, &att).await);
    assert_eq!(sweep_at(&env, 50 * HOUR).await.visited, 0);
    assert!(served(&env, &att).await);
    assert_eq!(usage(&env, &alice.actor).await, 5);
}

#[tokio::test]
async fn a_deleted_message_lets_its_uploads_go_once_its_claim_is_stale() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "a.png").await;
    let m = post(&env, &alice, &chan, carrying(&[&att])).await;

    at(&env, 60);
    let (s, _) = call(&env, Some(&alice), "DELETE", &chan.message(id(&m)), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // The delete asked for a sweep now.
    assert_eq!(row(&env, id(&att)).await.unwrap().sweep_at, at(&env, 60));

    // A claim younger than the staleness window counts as held, whatever
    // its holder says: a writer may be about to store it.
    let swept = sweep_at(&env, 120).await;
    assert_eq!((swept.visited, swept.removed), (1, 0));
    assert!(served(&env, &att).await);

    // Once it is stale, the tombstone is asked, and holds nothing.
    let swept = sweep_at(&env, 11 * 60).await;
    assert_eq!(swept.removed, 1);
    assert!(removed(&env, &att).await);
    assert_eq!(usage(&env, &alice.actor).await, 0);
}

#[tokio::test]
async fn an_edit_that_drops_an_attachment_lets_it_go() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let dropped = png(&env, &alice, "old.png").await;
    let kept = text_file(&env, &alice).await;
    let m = post(&env, &alice, &chan, carrying(&[&dropped, &kept])).await;
    let kept_due = row(&env, id(&kept)).await.unwrap().sweep_at;

    at(&env, 60);
    let mut body = carrying(&[&kept]);
    body["content"]["text"] = json!("only the notes");
    let (s, edited) = call(
        &env,
        Some(&alice),
        "PATCH",
        &chan.message(id(&m)),
        Some(body),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{edited}");
    assert_eq!(edited["attachments"], json!([kept]));
    // Only the dropped upload is sent to be rechecked.
    assert_eq!(
        row(&env, id(&dropped)).await.unwrap().sweep_at,
        at(&env, 60)
    );
    assert_eq!(row(&env, id(&kept)).await.unwrap().sweep_at, kept_due);

    let swept = sweep_at(&env, 11 * 60).await;
    assert_eq!(swept.removed, 1);
    assert!(removed(&env, &dropped).await);
    assert!(served(&env, &kept).await);
    assert_eq!(holders(&env, id(&kept)).await, [format!("m {}", id(&m))]);

    // Attaching a removed upload again is refused.
    let (s, p) = call(
        &env,
        Some(&alice),
        "PATCH",
        &chan.message(id(&m)),
        Some(carrying(&[&kept, &dropped])),
    )
    .await;
    assert_problem(s, StatusCode::BAD_REQUEST, &p);
}

#[tokio::test]
async fn a_claim_after_the_sweeper_read_stops_the_removal() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let att = png(&env, &alice, "a.png").await;
    let media = media(&env);

    // The sweeper read the row, then a message claimed the upload: the
    // removal, guarded on what it read, does not happen.
    let read = row(&env, id(&att)).await.unwrap();
    let holder = Holder::Message {
        id: "msg_racing",
        scope: "chn_racing",
    };
    let claim = media
        .claim(&[id(&att).to_owned()], holder)
        .await
        .unwrap()
        .expect("a live upload is claimed");
    assert!(claim.fresh(at(&env, 0)));
    assert!(
        !media
            .rows()
            .start_removal(id(&att), LIVE, read.claims)
            .await
            .unwrap()
    );
    let after = row(&env, id(&att)).await.unwrap();
    assert_eq!(
        (after.state.as_str(), after.claims),
        (LIVE, read.claims + 1)
    );
    assert!(served(&env, &att).await);
}

#[tokio::test]
async fn a_message_stored_after_a_sweep_is_refused() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let chan = public_channel(&env, &alice).await;
    let att = png(&env, &alice, "a.png").await;
    let media = media(&env);

    // The sweeper has started removing the upload…
    let read = row(&env, id(&att)).await.unwrap();
    assert!(
        media
            .rows()
            .start_removal(id(&att), LIVE, read.claims)
            .await
            .unwrap()
    );
    // …so a claim fails and leaves no reference behind…
    let holder = Holder::Message {
        id: "msg_late",
        scope: "chn_late",
    };
    let claim = media.claim(&[id(&att).to_owned()], holder).await.unwrap();
    assert_eq!(claim, None);
    assert!(holders(&env, id(&att)).await.is_empty());
    assert_eq!(row(&env, id(&att)).await.unwrap().state, REMOVING);

    // …and a message carrying it is refused, before and after the
    // removal finishes (when the upload comes due).
    for then in [25 * HOUR, 26 * HOUR] {
        let (s, p) = call(
            &env,
            Some(&alice),
            "POST",
            &chan.messages(),
            Some(carrying(&[&att])),
        )
        .await;
        assert_problem(s, StatusCode::BAD_REQUEST, &p);
        sweep_at(&env, then).await;
    }
    assert!(removed(&env, &att).await);
    let (s, page) = call(&env, None, "GET", &chan.messages(), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(page["items"], json!([]), "{page}");
}

#[tokio::test]
async fn an_upload_stuck_storing_is_removed_after_a_day() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let rows = media(&env).rows();
    let now = at(&env, 0);
    // An upload whose request died between its row and its object.
    let doc = json!({
        "id": "att_stuck", "mime": "image/png", "size": 2,
        "url": "https://providera.com/media/x/stuck.png",
    })
    .to_string();
    rows.create_upload(&NewUpload {
        upload_id: "att_stuck",
        uploader: &alice.actor,
        target: "providera.com",
        local: true,
        doc: &doc,
        bytes: 2,
        sweep_at: now + 24 * HOUR,
        created_at: now,
    })
    .await
    .unwrap();
    rows.charge(&alice.actor, 2, 1 << 20).await.unwrap();
    store
        .put(
            "media/att_stuck/file",
            Bytes::from_static(b"ab"),
            "image/png",
        )
        .await
        .unwrap();
    assert_eq!(usage(&env, &alice.actor).await, 2);

    sweep_at(&env, 23 * HOUR).await;
    assert_eq!(
        rows.upload_row("att_stuck").await.unwrap().unwrap().state,
        STORING
    );
    let swept = sweep_at(&env, 25 * HOUR).await;
    assert_eq!(swept.removed, 1);
    assert!(rows.upload_row("att_stuck").await.unwrap().is_none());
    assert!(store.keys().is_empty(), "{:?}", store.keys());
    assert_eq!(usage(&env, &alice.actor).await, 0);
}

#[tokio::test]
async fn a_remote_upload_is_never_swept() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (s, att) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "a.png", "image/png", PNG_2X3),
            text("target", "providerb.com"),
        ],
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{att}");
    assert_eq!(sweep_at(&env, 30 * 24 * HOUR).await.visited, 0);
    assert!(served(&env, &att).await);
}
