//! What an upload is, from its bytes (§5.8 *POST /api/media*).
//!
//! A provider MUST NOT record a type that clients show inline (`image/*`
//! other than `image/svg+xml`, `video/*`, `audio/*`) unless the stored
//! bytes confirm it. We confirm by the file's signature: such a type is
//! recorded only when the bytes sniff as it, whatever was declared.

/// What a file that cannot be typed is recorded as.
pub const OCTET_STREAM: &str = "application/octet-stream";

/// The raster formats a `thumbnail` part may be (§5.8 *Thumbnail*: an
/// `image/*` preview clients show in place of the file). Vector images
/// (SVG) and exotic image types are refused: a thumbnail exists to be
/// drawn by any client.
pub const THUMBNAIL_TYPES: [&str; 5] = [
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
];

/// Whether clients show `mime` inline, so its bytes must confirm it.
pub fn shown_inline(mime: &str) -> bool {
    (mime.starts_with("image/") && mime != "image/svg+xml")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
}

/// The type the bytes' signature shows, if known.
pub(super) fn sniffed(bytes: &[u8]) -> Option<&'static str> {
    infer::get(bytes).map(|t| t.mime_type())
}

/// The `mime` to record for `bytes`, declared (by the `file` part's
/// `Content-Type`) as `declared`.
///
/// * A type shown inline is recorded only as the bytes' own type.
/// * A declared type shown inline that the bytes do not confirm is
///   [`OCTET_STREAM`] (§5.8: "when it cannot confirm such a type").
/// * Otherwise the declared type, when it is a well-formed media type
///   (parameters dropped, lower-cased), or failing that a type the bytes
///   show.
/// * Otherwise [`OCTET_STREAM`].
pub fn determine(declared: Option<&str>, bytes: &[u8]) -> String {
    let sniffed = sniffed(bytes);
    if let Some(s) = sniffed.filter(|s| shown_inline(s)) {
        return s.to_owned();
    }
    let declared = declared.and_then(essence);
    if declared.as_deref().is_some_and(shown_inline) {
        return OCTET_STREAM.to_owned();
    }
    declared
        .filter(|d| d != OCTET_STREAM)
        .or_else(|| sniffed.map(str::to_owned))
        .unwrap_or_else(|| OCTET_STREAM.to_owned())
}

/// The type of a `thumbnail` part's bytes, if they are one of the raster
/// image formats a thumbnail may be.
pub fn thumbnail_type(bytes: &[u8]) -> Option<&'static str> {
    sniffed(bytes).filter(|s| THUMBNAIL_TYPES.contains(s))
}

/// `(width, height)` of an image, from its header, when `mime` is an image
/// type and the header can be read. Values past `u32` are not reported.
pub fn dimensions(mime: &str, bytes: &[u8]) -> Option<(u32, u32)> {
    if !mime.starts_with("image/") || mime == "image/svg+xml" {
        return None;
    }
    let size = imagesize::blob_size(bytes).ok()?;
    Some((
        u32::try_from(size.width).ok()?,
        u32::try_from(size.height).ok()?,
    ))
}

/// A media type's essence (`type/subtype`, lower-cased), if `v` is one
/// that §2's `MimeType` pattern accepts once its parameters are dropped.
pub fn essence(v: &str) -> Option<String> {
    let essence = v.split(';').next()?.trim().to_ascii_lowercase();
    let (kind, sub) = essence.split_once('/')?;
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    (token(kind) && token(sub)).then_some(essence)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 2×3 PNG header (signature, IHDR).
    pub(crate) const PNG_2X3: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0,
        0, 2, 0, 0, 0, 3, 8, 6, 0, 0, 0, 0, 0, 0, 0,
    ];

    #[test]
    fn inline_types_need_the_bytes_to_confirm_them() {
        assert_eq!(determine(Some("image/png"), PNG_2X3), "image/png");
        // Declared as something else: the bytes win.
        assert_eq!(determine(Some("application/pdf"), PNG_2X3), "image/png");
        assert_eq!(determine(None, PNG_2X3), "image/png");
        // Declared inline, bytes unknown: refused.
        assert_eq!(determine(Some("image/png"), b"not a png"), OCTET_STREAM);
        assert_eq!(determine(Some("video/mp4"), b"plain text"), OCTET_STREAM);
        assert_eq!(determine(Some("audio/mpeg"), b""), OCTET_STREAM);
        // Even when the bytes show some other, non-inline type.
        assert_eq!(
            determine(Some("image/png"), b"<script>alert(1)</script>"),
            OCTET_STREAM
        );
    }

    #[test]
    fn other_types_are_recorded_as_declared() {
        assert_eq!(
            determine(Some("Text/Plain; charset=utf-8"), b"hello"),
            "text/plain"
        );
        assert_eq!(determine(Some("image/svg+xml"), b"<svg/>"), "image/svg+xml");
        assert_eq!(determine(Some("text/html"), b"<p>"), "text/html");
        assert_eq!(determine(Some("not a type"), b"hello"), OCTET_STREAM);
        assert_eq!(determine(None, b"hello"), OCTET_STREAM);
    }

    #[test]
    fn a_non_inline_sniffed_type_stands_in_for_a_missing_declaration() {
        let pdf = b"%PDF-1.7\n";
        assert_eq!(determine(None, pdf), "application/pdf");
        assert_eq!(determine(Some(OCTET_STREAM), pdf), "application/pdf");
        // A declared non-inline type wins (a .docx is a zip).
        assert_eq!(
            determine(Some("application/x-custom"), pdf),
            "application/x-custom"
        );
    }

    #[test]
    fn thumbnails_must_be_raster_images() {
        assert_eq!(thumbnail_type(PNG_2X3), Some("image/png"));
        assert_eq!(thumbnail_type(b"<svg/>"), None);
        assert_eq!(thumbnail_type(b"%PDF-1.7\n"), None);
    }

    #[test]
    fn image_dimensions_come_from_the_header() {
        assert_eq!(dimensions("image/png", PNG_2X3), Some((2, 3)));
        assert_eq!(dimensions("video/mp4", PNG_2X3), None);
        assert_eq!(dimensions("image/png", b"short"), None);
    }

    #[test]
    fn essence_follows_the_mime_type_pattern() {
        assert_eq!(essence("image/PNG").as_deref(), Some("image/png"));
        assert_eq!(essence("a/b; q=1").as_deref(), Some("a/b"));
        for bad in ["", "a", "a/", "/b", "a/b/c", "a b/c", "a/(b)"] {
            assert_eq!(essence(bad), None, "{bad}");
        }
    }
}
