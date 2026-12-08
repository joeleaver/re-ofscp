use super::*;
use axum::http::header::IF_NONE_MATCH;

fn object(mime: &str, filename: &str) -> MediaObject {
    MediaObject {
        token: "t".repeat(token::TOKEN_LEN),
        upload_id: "att_1".to_owned(),
        role: "file".to_owned(),
        object_key: "media/att_1/file".to_owned(),
        mime: mime.to_owned(),
        size: 10,
        filename: filename.to_owned(),
        name: token::url_name(Some(filename)),
        hash: super::super::upload::hash(b"0123456789"),
    }
}

fn range_headers(range: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(RANGE, header(range));
    h
}

#[test]
fn single_ranges_are_honoured() {
    let tag = HeaderValue::from_static("\"x\"");
    let r = |spec: &str| requested_range(&range_headers(spec), &tag, 10);
    assert_eq!(r("bytes=0-4"), Ranged::Part(0..=4));
    assert_eq!(r("bytes=5-"), Ranged::Part(5..=9));
    assert_eq!(r("bytes=5-100"), Ranged::Part(5..=9));
    assert_eq!(r("bytes=-3"), Ranged::Part(7..=9));
    assert_eq!(r("bytes=-30"), Ranged::Part(0..=9));
    assert_eq!(r("bytes=10-"), Ranged::Unsatisfiable);
    assert_eq!(r("bytes=-0"), Ranged::Unsatisfiable);
    // Not honoured: the whole object.
    for spec in [
        "bytes=0-1,3-4",
        "items=0-1",
        "bytes=4-2",
        "bytes=-",
        "bytes=a-b",
        "bytes=+1-2",
        "bytes 0-1",
    ] {
        assert_eq!(r(spec), Ranged::Full, "{spec}");
    }
    assert_eq!(requested_range(&HeaderMap::new(), &tag, 10), Ranged::Full);
}

#[test]
fn if_range_must_name_the_current_tag() {
    let tag = HeaderValue::from_static("\"x\"");
    let mut h = range_headers("bytes=0-1");
    h.insert(IF_RANGE, HeaderValue::from_static("\"x\""));
    assert_eq!(requested_range(&h, &tag, 10), Ranged::Part(0..=1));
    h.insert(IF_RANGE, HeaderValue::from_static("\"y\""));
    assert_eq!(requested_range(&h, &tag, 10), Ranged::Full);
}

#[test]
fn only_media_types_are_inline() {
    let d = |mime: &str| disposition(&object(mime, "a.bin"));
    assert_eq!(d("image/png"), "inline; filename=\"a.bin\"");
    assert_eq!(d("video/mp4"), "inline; filename=\"a.bin\"");
    assert_eq!(d("audio/ogg"), "inline; filename=\"a.bin\"");
    assert_eq!(d("image/svg+xml"), "attachment; filename=\"a.bin\"");
    assert_eq!(d("text/html"), "attachment; filename=\"a.bin\"");
    assert_eq!(
        d("application/octet-stream"),
        "attachment; filename=\"a.bin\""
    );
}

#[test]
fn other_file_names_are_encoded() {
    let d = disposition(&object("text/plain", "naïve \"plan\".txt"));
    assert_eq!(
        d,
        "attachment; filename=\"na_ve_plan_.txt\"; filename*=UTF-8''na%C3%AFve%20%22plan%22.txt"
    );
    // No file name: the URL's.
    let d = disposition(&object("text/plain", ""));
    assert_eq!(d, "attachment; filename=\"file\"");
}

#[test]
fn the_entity_tag_is_the_content_hash() {
    let o = object("image/png", "a.png");
    let tag = etag(&o);
    assert!(tag.to_str().unwrap().starts_with('"'));
    let mut h = HeaderMap::new();
    h.insert(IF_NONE_MATCH, tag.clone());
    assert!(crate::etag::not_modified(&tag, &h));
    h.insert(IF_NONE_MATCH, HeaderValue::from_static("\"other\", *"));
    assert!(crate::etag::not_modified(&tag, &h));
    h.insert(IF_NONE_MATCH, HeaderValue::from_static("\"other\""));
    assert!(!crate::etag::not_modified(&tag, &h));
}
