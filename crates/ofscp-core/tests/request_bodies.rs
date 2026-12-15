//! What the spec's request bodies accept and refuse (reactions §7.1, joins
//! §5.7, notification marks §10.1, invites §5.6): the schema and the type
//! agree on every valid and mistyped body. The round trip of each sample is
//! in `roundtrip.rs`.

mod common;
mod samples;

use ofscp_core::wire::*;
use samples::{read, schema_errors};
use serde_json::{Value, json};

/// `{}` is a valid body (§7.1): no `unicode`, no `image`.
#[test]
fn an_empty_reaction_body_is_the_default() {
    let empty: ReactionPut =
        serde_json::from_str(&read("reaction-put-request.empty.sample.json")).unwrap();
    assert_eq!(empty, ReactionPut::default());
}

/// The schema refuses an `http` image. Like `Reaction::image`, the type
/// keeps it a plain string and leaves the check to whoever fetches it, so
/// the sample decodes but fails validation.
#[test]
fn an_http_reaction_image_is_refused_by_the_schema() {
    let text = read("reaction-put-request.http-image.invalid.json");
    assert!(serde_json::from_str::<ReactionPut>(&text).is_ok());
    let instance: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors("reaction-put-request.json", &instance).is_empty());
}

/// What the schema refuses for a field's type, the type refuses too.
#[test]
fn reaction_body_refuses_mistyped_fields() {
    for bad in [
        json!({ "unicode": null }),
        json!({ "image": null }),
        json!({ "unicode": 1 }),
    ] {
        assert!(
            !schema_errors("reaction-put-request.json", &bad).is_empty(),
            "{bad} passes the schema, so this test no longer checks it"
        );
        assert!(
            serde_json::from_value::<ReactionPut>(bad.clone()).is_err(),
            "{bad} decodes"
        );
    }
}

/// §5.7: `{}` is the default join body, and unknown fields are ignored.
/// The schema sets no length limit, so neither does the type.
#[test]
fn a_join_body_may_hold_any_message_or_none() {
    let empty: JoinCreate =
        serde_json::from_str(&read("join-create-request.empty.sample.json")).unwrap();
    assert_eq!(empty, JoinCreate::default());
    let long = "x".repeat(100_000);
    for (body, message) in [
        (json!({ "message": "" }), Some("")),
        (json!({ "message": long }), Some(long.as_str())),
        (json!({ "com.example.x": [1] }), None),
    ] {
        assert!(schema_errors("join-create-request.json", &body).is_empty());
        let decoded: JoinCreate = serde_json::from_value(body).unwrap();
        assert_eq!(decoded.message.as_deref(), message);
        let back = serde_json::to_value(&decoded).unwrap();
        assert!(schema_errors("join-create-request.json", &back).is_empty());
        assert_eq!(serde_json::from_value::<JoinCreate>(back).unwrap(), decoded);
    }
}

/// A join body is an object and its `message` a string, never `null`
/// (§5.7): the spec's invalid sample and every other mistyped one fail both
/// the schema and the type.
#[test]
fn a_mistyped_join_body_is_refused() {
    let sample: Value =
        serde_json::from_str(&read("join-create-request.null-message.invalid.json")).unwrap();
    assert_eq!(sample, json!({ "message": null }));
    for bad in [
        sample,
        json!({ "message": 1 }),
        json!({ "message": false }),
        json!({ "message": ["hi"] }),
        json!({ "message": { "text": "hi" } }),
        json!(null),
        json!("hi"),
        json!(true),
        json!(1),
        json!([]),
        json!(["hi"]),
        json!([null]),
        json!([{ "message": "hi" }]),
    ] {
        assert!(
            !schema_errors("join-create-request.json", &bad).is_empty(),
            "{bad} passes the schema, so this test no longer checks it"
        );
        assert!(
            serde_json::from_value::<JoinCreate>(bad.clone()).is_err(),
            "{bad} decodes"
        );
        assert!(
            serde_json::from_str::<JoinCreate>(&bad.to_string()).is_err(),
            "{bad} decodes from text"
        );
    }
}

/// §10.1: `ids` is optional and may be empty, an id may be any string, and
/// unknown fields are ignored.
#[test]
fn a_mark_body_may_name_any_ids_or_none() {
    let schema = "notifications-mark-request.json";
    let empty: NotificationsMarkRequest =
        serde_json::from_str(&read("notifications-mark-request.empty.sample.json")).unwrap();
    assert_eq!(empty, NotificationsMarkRequest::default());
    for (body, ids) in [
        (json!({ "ids": [] }), Some(vec![])),
        (
            json!({ "ids": ["ntf_1", "not an id", ""] }),
            Some(vec!["ntf_1", "not an id", ""]),
        ),
        (json!({ "com.example.x": [1] }), None),
    ] {
        assert!(schema_errors(schema, &body).is_empty(), "{body}");
        let decoded: NotificationsMarkRequest = serde_json::from_value(body.clone()).unwrap();
        let text: NotificationsMarkRequest = serde_json::from_str(&body.to_string()).unwrap();
        assert_eq!(decoded, text);
        let want = ids.map(|ids| ids.into_iter().map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(decoded.ids, want);
        if decoded.ids.is_some() {
            assert_eq!(serde_json::to_value(&decoded).unwrap(), body);
        }
    }
}

/// A mark body is an object and its `ids` an array of strings, never `null`
/// (§10.1): the spec's invalid samples and every other mistyped one fail both
/// the schema and the type.
#[test]
fn a_mistyped_mark_body_is_refused() {
    let sample = |name: &str| serde_json::from_str::<Value>(&read(name)).unwrap();
    let null_ids = sample("notifications-mark-request.null-ids.invalid.json");
    assert_eq!(null_ids, json!({ "ids": null }));
    let non_string = sample("notifications-mark-request.non-string-id.invalid.json");
    assert_eq!(non_string, json!({ "ids": ["ntf_1", 1] }));
    for bad in [
        null_ids,
        non_string,
        json!({ "ids": "ntf_1" }),
        json!({ "ids": {} }),
        json!({ "ids": 1 }),
        json!({ "ids": false }),
        json!({ "ids": [null] }),
        json!({ "ids": ["ntf_1", ["ntf_2"]] }),
        json!(null),
        json!("ntf_1"),
        json!(1),
        json!([]),
        json!([["ntf_1"]]),
        json!([null]),
        json!([{ "ids": ["ntf_1"] }]),
    ] {
        assert!(
            !schema_errors("notifications-mark-request.json", &bad).is_empty(),
            "{bad} passes the schema, so this test no longer checks it"
        );
        assert!(
            serde_json::from_value::<NotificationsMarkRequest>(bad.clone()).is_err(),
            "{bad} decodes"
        );
        assert!(
            serde_json::from_str::<NotificationsMarkRequest>(&bad.to_string()).is_err(),
            "{bad} decodes from text"
        );
    }
}

/// An invite create body is an object, and a present field holds a value of
/// its type, never `null` (§5.6): the schema and the type agree.
#[test]
fn a_mistyped_invite_create_body_is_refused() {
    let full = json!({
        "channelId": "chn_1", "role": "member", "grantsGuest": false,
        "maxUses": 2, "expiresAt": "2025-03-01T12:00:00Z"
    });
    let mut bad = vec![
        json!(null),
        json!("member"),
        json!(1),
        json!([]),
        json!([null, "member", false, 2, null]),
        json!(["chn_1", "member", false, 2, "2025-03-01T12:00:00Z"]),
        json!([full]),
    ];
    for field in full.as_object().unwrap().keys() {
        let mut body = full.clone();
        body[field] = Value::Null;
        bad.push(body);
        bad.push(json!({ field: null }));
    }
    for bad in bad {
        assert!(
            !schema_errors("invite-create-request.json", &bad).is_empty(),
            "{bad} passes the schema, so this test no longer checks it"
        );
        assert!(
            serde_json::from_value::<InviteCreateRequest>(bad.clone()).is_err(),
            "{bad} decodes"
        );
        assert!(
            serde_json::from_str::<InviteCreateRequest>(&bad.to_string()).is_err(),
            "{bad} decodes from text"
        );
    }
    for good in [full, json!({}), json!({ "com.example.x": [1] })] {
        assert!(schema_errors("invite-create-request.json", &good).is_empty());
        assert!(serde_json::from_value::<InviteCreateRequest>(good).is_ok());
    }
}
