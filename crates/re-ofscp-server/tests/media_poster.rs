//! `POST /api/media` (§5.8 *Thumbnail*): poster frames for H.264 video,
//! made by the worker process (docs/decisions/0039), and the uploader's
//! own `thumbnail` part wherever none is made.

mod common;

use axum::http::StatusCode;
use common::groups::local;
use common::media::{PNG_2X3, file, media_env, upload};

const H264: &[u8] = include_bytes!("fixtures/media/clip-h264.mp4");
const WEBM: &[u8] = include_bytes!("fixtures/media/clip.webm");

#[tokio::test]
async fn an_h264_video_gets_a_poster_frame_stored_and_charged_with_it() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "clip.mp4", "video/mp4", H264)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    common::schema("attachment.json").validate(&body).unwrap();
    assert_eq!(body["mime"], "video/mp4");
    assert_eq!(
        (&body["width"], &body["height"]),
        (&640.into(), &360.into())
    );
    let thumb = &body["thumbnail"];
    assert_eq!(thumb["mime"], "image/jpeg", "{body}");
    assert_eq!(
        (&thumb["width"], &thumb["height"]),
        (&480.into(), &270.into())
    );
    // Stored beside the file, a real picture, and paid for by the
    // uploader with the file.
    let id = body["id"].as_str().unwrap();
    let stored = store.bytes(&format!("media/{id}/thumb")).unwrap();
    assert_eq!(thumb["size"], stored.len());
    let made = image::load_from_memory(&stored).unwrap();
    assert_eq!((made.width(), made.height()), (480, 270));
    let media = env.state.media.as_ref().unwrap();
    let usage = media.rows().usage(&alice.actor).await.unwrap();
    assert_eq!(usage, Some((H264.len() + stored.len()) as i64));
}

#[tokio::test]
async fn the_uploaders_thumbnail_wins_over_a_poster_frame() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "clip.mp4", "video/mp4", H264),
            file("thumbnail", "mine.png", "image/png", PNG_2X3),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["thumbnail"]["mime"], "image/png");
    assert_eq!(body["thumbnail"]["size"], PNG_2X3.len());
}

#[tokio::test]
async fn a_webm_keeps_the_uploaders_thumbnail_or_has_none() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "clip.webm", "video/webm", WEBM)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.get("thumbnail").is_none(), "{body}");
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "clip.webm", "video/webm", WEBM),
            file("thumbnail", "mine.png", "image/png", PNG_2X3),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["thumbnail"]["mime"], "image/png");
}

#[tokio::test]
async fn a_damaged_h264_video_is_stored_without_a_poster_frame() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    // Its keyframe cut off, and its media data overwritten.
    let cut = &H264[..H264.len() / 2];
    let mdat = H264.windows(4).position(|w| w == b"mdat").unwrap() + 4;
    let mut scrambled = H264.to_vec();
    for (i, b) in scrambled[mdat..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(151) ^ 0x5a;
    }
    for (name, video) in [("cut.mp4", cut), ("scrambled.mp4", &scrambled[..])] {
        let (status, body) = upload(
            &env,
            Some(&alice),
            &[file("file", name, "video/mp4", video)],
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{name}: {body}");
        assert_eq!(body["mime"], "video/mp4", "{name}");
        assert!(body.get("thumbnail").is_none(), "{name}: {body}");
    }
}
