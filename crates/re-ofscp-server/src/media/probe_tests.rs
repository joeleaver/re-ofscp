//! Probing real files (made with ffmpeg: `tests/fixtures/media`), and
//! thumbnails made from images encoded here.

use std::io::Cursor;

use image::{DynamicImage, ImageFormat, RgbImage, RgbaImage};

use super::*;
use crate::media::thumbnail::{EDGE, Generated};

macro_rules! fixture {
    ($name:literal) => {
        Bytes::from_static(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/media/",
            $name
        )))
    };
}

/// Whether `ms` is within 50 ms of `want` (containers round, and encoders
/// pad audio).
fn about(ms: Option<u64>, want: u64) -> bool {
    ms.is_some_and(|ms| ms.abs_diff(want) <= 50)
}

#[test]
fn a_video_has_its_size_and_its_longest_tracks_duration() {
    for (mime, bytes, secs) in [
        ("video/mp4", fixture!("clip.mp4"), 2000),
        ("video/webm", fixture!("clip.webm"), 1500),
    ] {
        let p = probe(mime, &bytes, true);
        assert_eq!((p.width, p.height), (Some(160), Some(90)), "{mime}");
        assert!(about(p.duration_ms, secs), "{mime}: {p:?}");
        // No video frames are decoded here, so no thumbnail.
        assert_eq!(p.thumbnail, None, "{mime}");
    }
}

#[test]
fn audio_has_a_duration_and_no_size() {
    for (mime, bytes) in [
        ("audio/mpeg", fixture!("tone.mp3")),
        ("audio/ogg", fixture!("tone.ogg")),
        ("audio/flac", fixture!("tone.flac")),
        ("audio/wav", fixture!("tone.wav")),
    ] {
        let p = probe(mime, &bytes, true);
        assert!(about(p.duration_ms, 1000), "{mime}: {p:?}");
        assert_eq!(
            (p.width, p.height, p.thumbnail),
            (None, None, None),
            "{mime}"
        );
    }
}

#[test]
fn a_video_recorded_as_audio_shows_no_size() {
    let p = probe("audio/mp4", &fixture!("clip.mp4"), false);
    assert_eq!((p.width, p.height), (None, None));
    assert!(about(p.duration_ms, 2000), "{p:?}");
}

#[test]
fn bytes_that_are_not_media_show_nothing() {
    for mime in ["video/mp4", "audio/mpeg", "image/png", "text/plain"] {
        let junk = Bytes::from_static(b"\x00\x00\x00\x18ftypmp42 and then nonsense");
        assert_eq!(probe(mime, &junk, true), Probed::default(), "{mime}");
    }
    // A truncated container: its header is cut off part way.
    let cut = fixture!("clip.mp4").slice(..200);
    let p = probe("video/mp4", &cut, true);
    assert_eq!(p.thumbnail, None);
}

fn encoded(image: DynamicImage, format: ImageFormat) -> Bytes {
    let mut out = Vec::new();
    image.write_to(&mut Cursor::new(&mut out), format).unwrap();
    Bytes::from(out)
}

/// A `w` × `h` image of noise, so it does not compress to nothing.
fn noise(w: u32, h: u32) -> RgbImage {
    RgbImage::from_fn(w, h, |x, y| {
        let v = (x.wrapping_mul(7919) ^ y.wrapping_mul(104_729)) as u8;
        image::Rgb([v, v.wrapping_mul(3), v.wrapping_add(x as u8)])
    })
}

#[test]
fn a_large_image_gets_a_jpeg_thumbnail_that_keeps_its_shape() {
    let png = encoded(DynamicImage::ImageRgb8(noise(1200, 600)), ImageFormat::Png);
    let p = probe("image/png", &png, true);
    assert_eq!((p.width, p.height), (Some(1200), Some(600)));
    let Some(Generated { mime, bytes }) = p.thumbnail else {
        panic!("no thumbnail: {p:?}");
    };
    assert_eq!(mime, "image/jpeg");
    let made = image::load_from_memory(&bytes).unwrap();
    assert_eq!((made.width(), made.height()), (EDGE, EDGE / 2));
    assert!(bytes.len() < png.len());
}

#[test]
fn a_transparent_image_gets_a_png_thumbnail() {
    let rgba = RgbaImage::from_fn(300, 900, |x, y| {
        image::Rgba([x as u8, y as u8, (x ^ y) as u8, (x % 251) as u8])
    });
    let png = encoded(DynamicImage::ImageRgba8(rgba), ImageFormat::Png);
    let made = probe("image/png", &png, true).thumbnail.unwrap();
    assert_eq!(made.mime, "image/png");
    let made = image::load_from_memory(&made.bytes).unwrap();
    assert_eq!((made.width(), made.height()), (EDGE / 3, EDGE));
}

#[test]
fn no_thumbnail_when_the_uploader_sent_one_or_the_image_is_small() {
    let big = encoded(DynamicImage::ImageRgb8(noise(1200, 600)), ImageFormat::Jpeg);
    assert_eq!(probe("image/jpeg", &big, false).thumbnail, None);
    let small = encoded(DynamicImage::ImageRgb8(noise(EDGE, 100)), ImageFormat::Png);
    let p = probe("image/png", &small, true);
    assert_eq!((p.width, p.thumbnail), (Some(EDGE), None));
}

#[test]
fn an_image_that_lies_about_its_size_gets_no_thumbnail() {
    // The header says 1200 × 600; the decoder is held to it, so a file
    // whose header claims more than its data holds fails to decode.
    let mut png = encoded(DynamicImage::ImageRgb8(noise(1200, 600)), ImageFormat::Png).to_vec();
    png.truncate(png.len() / 2);
    let p = probe("image/png", &Bytes::from(png), true);
    assert_eq!((p.width, p.height), (Some(1200), Some(600)));
    assert_eq!(p.thumbnail, None);
}

#[test]
fn an_image_past_the_pixel_cap_gets_no_thumbnail() {
    let (w, h) = (10_000, 5_001);
    assert!(u64::from(w) * u64::from(h) > thumbnail::MAX_PIXELS);
    assert_eq!(thumbnail::generate("image/png", b"irrelevant", w, h), None);
}
