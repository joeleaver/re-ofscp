//! Thumbnails the provider makes from an uploaded image (§5.8 *Thumbnail*:
//! "The provider MAY generate one from the stored bytes"; docs/decisions/0029
//! *Dimensions, durations and thumbnails*), and from a video's poster frame
//! ([`from_frame`]; docs/decisions/0039).
//!
//! Only an image larger than [`EDGE`] on a side gets one: a smaller image
//! is its own preview. The decoder is told the size the header declared
//! ([`super::sniff::dimensions`]) and an allocation cap, so a file that
//! claims one size and decodes to another, or that would inflate past
//! [`MAX_ALLOC`] (a decompression bomb), is refused rather than decoded.

use std::io::Cursor;

use bytes::Bytes;
use image::codecs::jpeg::JpegEncoder;
use image::{DynamicImage, ImageDecoder as _, ImageFormat, ImageReader, Limits, RgbImage};

use super::poster::Frame;

/// The longest side of a generated thumbnail, in pixels.
pub const EDGE: u32 = 480;

/// The most pixels an image may have to get a thumbnail.
pub const MAX_PIXELS: u64 = 50_000_000;

/// The most memory one decode may allocate.
pub const MAX_ALLOC: u64 = 256 * 1024 * 1024;

/// The JPEG quality of an opaque thumbnail.
const JPEG_QUALITY: u8 = 82;

/// A thumbnail made from an upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    /// `image/jpeg`, or `image/png` for an image with a pixel that is not
    /// opaque.
    pub mime: &'static str,
    pub bytes: Bytes,
}

/// A thumbnail of the image in `bytes`, recorded as `mime`, whose header
/// declares it `width` × `height`; `None` when it needs none, its type is
/// not one decoded here, or it does not decode within the limits.
pub fn generate(mime: &str, bytes: &[u8], width: u32, height: u32) -> Option<Generated> {
    if width <= EDGE && height <= EDGE {
        return None;
    }
    if u64::from(width).saturating_mul(u64::from(height)) > MAX_PIXELS {
        return None;
    }
    let format = match mime {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/gif" => ImageFormat::Gif,
        "image/webp" => ImageFormat::WebP,
        _ => return None,
    };
    let mut limits = Limits::default();
    limits.max_image_width = Some(width);
    limits.max_image_height = Some(height);
    limits.max_alloc = Some(MAX_ALLOC);
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().ok()?;
    // The decoded image itself must fit the cap too (`ImageReader::decode`
    // checks this; `into_decoder` leaves it to the caller).
    if decoder.total_bytes() > MAX_ALLOC {
        return None;
    }
    // A photo stored on its side with an EXIF orientation is shown upright
    // by browsers, so its thumbnail is turned the same way.
    let orientation = decoder.orientation().ok()?;
    // An animated GIF or WebP decodes to its first frame.
    let mut image = DynamicImage::from_decoder(decoder).ok()?;
    image.apply_orientation(orientation);
    let small = fit(image);
    let (mime, out) = if transparent(&small) {
        let mut out = Vec::new();
        small
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .ok()?;
        ("image/png", out)
    } else {
        ("image/jpeg", jpeg(&small.to_rgb8())?)
    };
    // A preview no smaller than the file helps nobody.
    if out.len() >= bytes.len() {
        return None;
    }
    Some(Generated {
        mime,
        bytes: Bytes::from(out),
    })
}

/// A video's poster frame (docs/decisions/0039) as a thumbnail: scaled
/// like an image's, always a JPEG (a decoded picture is opaque), and kept
/// however small, since a video is no preview of itself.
pub fn from_frame(frame: Frame) -> Option<Generated> {
    let (width, height) = (frame.width(), frame.height());
    let picture = RgbImage::from_raw(width, height, frame.into_rgb())?;
    let small = fit(DynamicImage::ImageRgb8(picture)).into_rgb8();
    Some(Generated {
        mime: "image/jpeg",
        bytes: Bytes::from(jpeg(&small)?),
    })
}

/// `image`, scaled down to fit [`EDGE`] × [`EDGE`] keeping its shape, or
/// as it is if it already fits.
pub fn fit(image: DynamicImage) -> DynamicImage {
    if image.width() <= EDGE && image.height() <= EDGE {
        image
    } else {
        image.thumbnail(EDGE, EDGE)
    }
}

/// `image` as a JPEG of the thumbnails' quality.
fn jpeg(image: &RgbImage) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, JPEG_QUALITY)
        .encode_image(image)
        .ok()?;
    Some(out)
}

/// Whether any pixel of `image` is not fully opaque: an opaque image with
/// an alpha channel (a common screenshot) still makes a JPEG.
fn transparent(image: &DynamicImage) -> bool {
    image.color().has_alpha() && image.to_rgba8().pixels().any(|p| p.0[3] != u8::MAX)
}
