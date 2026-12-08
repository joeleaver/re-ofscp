use axum::http::StatusCode;

use super::*;

const BOUNDARY: &str = "XyZ";
const CT: &str = "multipart/form-data; boundary=XyZ";

/// A part: name, optional file name and type, bytes.
struct P(
    &'static str,
    Option<(&'static str, &'static str)>,
    &'static [u8],
);

fn body(parts: &[P]) -> Bytes {
    let mut out = Vec::new();
    for P(name, file, bytes) in parts {
        out.extend_from_slice(format!("--{BOUNDARY}\r\n").as_bytes());
        match file {
            Some((filename, ct)) => out.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\
                     Content-Type: {ct}\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => out.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out.into()
}

async fn status(parts: &[P], max: usize) -> StatusCode {
    parse(Some(CT), body(parts), max)
        .await
        .err()
        .map_or(StatusCode::OK, |p| p.status())
}

#[tokio::test]
async fn every_part_is_read() {
    let form = parse(
        Some(CT),
        body(&[
            P("file", Some(("a.txt", "text/plain")), b"hello"),
            P("thumbnail", Some(("t.png", "image/png")), b"png"),
            P("target", None, b"B.Example:443"),
            P("width", None, b"640"),
            P("height", None, b"480"),
            P("durationMs", None, b"1500"),
        ]),
        100,
    )
    .await
    .unwrap();
    assert_eq!(&form.file.bytes[..], b"hello");
    assert_eq!(form.file.declared.as_deref(), Some("text/plain"));
    assert_eq!(form.file.filename.as_deref(), Some("a.txt"));
    assert_eq!(&form.thumbnail.unwrap().bytes[..], b"png");
    assert_eq!(form.target.unwrap().as_str(), "b.example");
    assert_eq!((form.width, form.height), (Some(640), Some(480)));
    assert_eq!(form.duration_ms, Some(1500));
}

#[tokio::test]
async fn only_the_file_is_required() {
    let form = parse(Some(CT), body(&[P("file", None, b"x")]), 100)
        .await
        .unwrap();
    assert!(form.thumbnail.is_none() && form.target.is_none());
    assert!(form.file.filename.is_none());
    assert_eq!(
        status(&[P("width", None, b"1")], 100).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn bad_forms_are_400() {
    let file = P("file", None, b"x");
    for parts in [
        vec![file, P("file", None, b"y")],
        vec![P("file", None, b"x"), P("other", None, b"y")],
        vec![P("file", None, b"x"), P("width", None, b"-1")],
        vec![P("file", None, b"x"), P("width", None, b"+1")],
        vec![P("file", None, b"x"), P("width", None, b"1.5")],
        vec![P("file", None, b"x"), P("height", None, b"")],
        vec![P("file", None, b"x"), P("width", None, b"4294967296")],
        vec![
            P("file", None, b"x"),
            P("target", None, b"not an authority"),
        ],
        vec![P("file", None, b"x"), P("target", None, b"a.example/path")],
    ] {
        assert_eq!(status(&parts, 100).await, StatusCode::BAD_REQUEST);
    }
    let long = [b'1'; 600];
    let long: &'static [u8] = Box::leak(Box::new(long));
    assert_eq!(
        status(&[P("file", None, b"x"), P("durationMs", None, long)], 100).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn not_multipart_is_400() {
    let err = parse(Some("application/json"), Bytes::from_static(b"{}"), 100)
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    let err = parse(None, Bytes::new(), 100).await.unwrap_err();
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    let err = parse(Some(CT), Bytes::from_static(b"garbage"), 100)
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oversized_files_are_413() {
    let big: &'static [u8] = &[0u8; 11];
    assert_eq!(
        status(&[P("file", None, big)], 10).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        status(&[P("file", None, b"x"), P("thumbnail", None, big)], 10).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        status(&[P("file", None, &big[..10])], 10).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn unusable_file_names_are_dropped() {
    let form = parse(
        Some(CT),
        body(&[P("file", Some(("   ", "text/plain")), b"x")]),
        100,
    )
    .await
    .unwrap();
    assert!(form.file.filename.is_none());
}
