//! `POST /api/media` (§5.8): the sizes and durations the provider reads
//! from the bytes, and the thumbnails it makes (src/media/probe.rs).

mod common;

use std::io::Cursor;

use axum::http::StatusCode;
use common::groups::local;
use common::media::{PNG_2X3, file, media_env, text, upload};
use image::{ImageFormat, RgbImage};

const MP4: &[u8] = include_bytes!("fixtures/media/clip.mp4");
const MP3: &[u8] = include_bytes!("fixtures/media/tone.mp3");

/// A `w`×`h` PNG of noise, which does not compress well.
fn big_png(w: u32, h: u32) -> Vec<u8> {
    let image = RgbImage::from_fn(w, h, |x, y| {
        let v = (x.wrapping_mul(31) ^ y.wrapping_mul(17)) as u8;
        image::Rgb([v, v.wrapping_mul(3), v.wrapping_add(x as u8)])
    });
    let mut out = Cursor::new(Vec::new());
    image.write_to(&mut out, ImageFormat::Png).unwrap();
    out.into_inner()
}

fn ms(v: &serde_json::Value) -> i64 {
    v.as_i64().unwrap_or_else(|| panic!("no duration: {v}"))
}

#[tokio::test]
async fn a_video_upload_has_the_size_and_duration_its_bytes_state() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    // The supplied values are wrong; the container's win.
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "clip.mp4", "video/mp4", MP4),
            text("width", "999"),
            text("height", "999"),
            text("durationMs", "5"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    common::schema("attachment.json").validate(&body).unwrap();
    assert_eq!(body["mime"], "video/mp4");
    assert_eq!((&body["width"], &body["height"]), (&160.into(), &90.into()));
    assert!((ms(&body["durationMs"]) - 2000).abs() <= 50, "{body}");
    // An MPEG-4 Part 2 video gets no poster frame: only H.264 is decoded
    // (docs/decisions/0039; tests/media_poster.rs).
    assert!(body.get("thumbnail").is_none(), "{body}");
}

#[tokio::test]
async fn an_audio_upload_has_a_duration_and_no_size() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "tone.mp3", "audio/mpeg", MP3),
            text("width", "640"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!((ms(&body["durationMs"]) - 1000).abs() <= 50, "{body}");
    // Audio has no size of its own; the supplied one stands.
    assert_eq!(body["width"], 640);
    assert!(body.get("height").is_none(), "{body}");
}

#[tokio::test]
async fn a_large_image_gets_a_thumbnail_stored_and_charged_with_it() {
    let (env, store) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let png = big_png(1200, 600);
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[file("file", "wide.png", "image/png", &png)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    common::schema("attachment.json").validate(&body).unwrap();
    assert_eq!(
        (&body["width"], &body["height"]),
        (&1200.into(), &600.into())
    );
    let thumb = &body["thumbnail"];
    assert_eq!(thumb["mime"], "image/jpeg", "{body}");
    assert_eq!(
        (&thumb["width"], &thumb["height"]),
        (&480.into(), &240.into())
    );
    let thumb_size = thumb["size"].as_u64().unwrap();
    assert!(thumb_size < png.len() as u64);
    assert!(thumb.get("filename").is_none(), "{thumb}");
    // Stored beside the file, and the uploader pays for both.
    let id = body["id"].as_str().unwrap();
    let key = format!("media/{id}/thumb");
    assert_eq!(store.bytes(&key).unwrap().len() as u64, thumb_size);
    let made = image::load_from_memory(&store.bytes(&key).unwrap()).unwrap();
    assert_eq!((made.width(), made.height()), (480, 240));
    let media = env.state.media.as_ref().unwrap();
    let usage = media.rows().usage(&alice.actor).await.unwrap();
    assert_eq!(usage, Some(png.len() as i64 + thumb_size as i64));
}

#[tokio::test]
async fn the_uploaders_thumbnail_is_kept_and_small_images_get_none() {
    let (env, _) = media_env(&[]).await;
    let alice = local(&env, "alice").await;
    let png = big_png(1200, 600);
    let (status, body) = upload(
        &env,
        Some(&alice),
        &[
            file("file", "wide.png", "image/png", &png),
            file("thumbnail", "mine.png", "image/png", PNG_2X3),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let thumb = &body["thumbnail"];
    assert_eq!(thumb["mime"], "image/png");
    assert_eq!(thumb["size"], PNG_2X3.len());
    // An image already within a thumbnail's size is its own thumbnail.
    let (status, small) = upload(
        &env,
        Some(&alice),
        &[file("file", "small.png", "image/png", &big_png(400, 300))],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{small}");
    assert!(small.get("thumbnail").is_none(), "{small}");
}
