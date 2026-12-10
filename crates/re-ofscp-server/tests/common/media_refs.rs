//! Uploads held by messages, reactions and avatars, and the sweeper that
//! removes the unheld ones (tests/media_refs*.rs).

use axum::http::StatusCode;
use re_ofscp_server::db::Ql;
use re_ofscp_server::media::Media;
use re_ofscp_server::media::rows::UploadRow;
use re_ofscp_server::media::sweep::Swept;
use serde_json::{Value, json};

use super::accounts::Env;
use super::groups::Party;
use super::harness::SIGNED_AT;
use super::media::{PNG_2X3, file, get, upload};

/// An hour, in seconds.
pub const HOUR: i64 = 60 * 60;

/// The provider's media.
pub fn media(env: &Env) -> &Media {
    env.state.media.as_deref().expect("a provider with media")
}

/// Move the clock to `secs` after [`SIGNED_AT`]; that moment in unix
/// seconds.
pub fn at(env: &Env, secs: i64) -> i64 {
    let t = SIGNED_AT + time::Duration::seconds(secs);
    env.clock.set(t);
    t.unix_timestamp()
}

/// One sweeper pass at `secs` after [`SIGNED_AT`].
pub async fn sweep_at(env: &Env, secs: i64) -> Swept {
    let now = at(env, secs);
    media(env).sweep(now).await.unwrap()
}

/// A 2×3 PNG uploaded by `by`, as `POST /api/media` returned it.
pub async fn png(env: &Env, by: &Party, name: &'static str) -> Value {
    let (status, body) = upload(env, Some(by), &[file("file", name, "image/png", PNG_2X3)]).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

/// A text file uploaded by `by`.
pub async fn text_file(env: &Env, by: &Party) -> Value {
    let (status, body) = upload(
        env,
        Some(by),
        &[file("file", "notes.txt", "text/plain", b"hello")],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

/// A plain-text message body carrying `attachments`.
pub fn carrying(attachments: &[&Value]) -> Value {
    json!({
        "content": {"mime": "text/plain", "text": "see attached"},
        "attachments": attachments,
    })
}

/// The id of an attachment or message.
pub fn id(v: &Value) -> &str {
    v["id"].as_str().expect("an id")
}

/// Upload `upload_id`'s row, if it still has one.
pub async fn row(env: &Env, upload_id: &str) -> Option<UploadRow> {
    media(env).rows().upload_row(upload_id).await.unwrap()
}

/// The holders (`UploadUse.holder`) of upload `upload_id`, sorted.
pub async fn holders(env: &Env, upload_id: &str) -> Vec<String> {
    let q = Ql::new("UploadUse.filter(.upload_id == ")
        .str(upload_id)
        .raw(")");
    let mut out: Vec<String> = env
        .state
        .db
        .fetch::<Value>(&q)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.data["holder"].as_str().unwrap().to_owned())
        .collect();
    out.sort();
    out
}

/// Whether the attachment `att` is still served.
pub async fn served(env: &Env, att: &Value) -> bool {
    let (status, _, _) = get(env, "GET", att["url"].as_str().unwrap(), &[]).await;
    match status {
        StatusCode::OK => true,
        StatusCode::NOT_FOUND => false,
        other => panic!("serving {att} answered {other}"),
    }
}

/// Whether upload `att` is gone: no row, no objects, not served.
pub async fn removed(env: &Env, att: &Value) -> bool {
    let gone = row(env, id(att)).await.is_none();
    if gone {
        assert!(!served(env, att).await, "a removed upload is still served");
        assert!(holders(env, id(att)).await.is_empty());
    }
    gone
}

/// The bytes charged to `owner`.
pub async fn usage(env: &Env, owner: &str) -> i64 {
    media(env).rows().usage(owner).await.unwrap().unwrap_or(0)
}
