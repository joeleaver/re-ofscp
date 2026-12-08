//! Every REST sample in the spec's `tests/` decodes into its type and
//! encodes back to the same JSON, so nothing a peer sends is lost or
//! misnamed; every sample the spec marks invalid is refused.
//!
//! The samples are read from the sibling checkout `../ofscp`
//! (`OFSCP_SPEC_DIR` overrides), as in `vectors.rs`. The samples listed in
//! `SCHEMA_CHECKED` are also validated against their schema. A missing spec
//! fails these tests; they never silently skip. The WebSocket (`ws-*`)
//! samples belong to the `ws` module, and the call-signalling (`call-*`)
//! samples are WebSocket payloads too (§9), so neither is covered here.

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use common::{errors_against, spec_dir};
use ofscp_core::signing::decode_public_key;
use ofscp_core::wire::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn tests_dir() -> PathBuf {
    spec_dir().join("tests")
}

fn read(name: &str) -> String {
    let path = tests_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({e}); clone lost-conn/ofscp beside this repo or set OFSCP_SPEC_DIR",
            path.display()
        )
    })
}

/// Decode `name` as `T` and encode it again; the failure, if any.
fn roundtrip<T: Serialize + DeserializeOwned>(name: &str) -> Option<String> {
    let text = read(name);
    let decoded: T = match serde_json::from_str(&text) {
        Ok(d) => d,
        Err(e) => return Some(format!("{name}: does not decode: {e}")),
    };
    let original: Value = serde_json::from_str(&text).unwrap();
    let back = serde_json::to_value(&decoded).unwrap();
    (back != original).then(|| format!("{name}: re-encodes as {back}"))
}

/// The REST samples, each with its type.
macro_rules! rest_samples {
    ($($file:literal => $ty:ty,)+) => {
        const REST: &[&str] = &[$($file),+];

        #[test]
        fn rest_samples_round_trip() {
            let failures: Vec<String> = [$( roundtrip::<$ty>($file), )+]
                .into_iter()
                .flatten()
                .collect();
            assert!(failures.is_empty(), "{}", failures.join("\n"));
        }
    };
}

rest_samples! {
    "attachment.sample.json" => Attachment,
    "call-description.sample.json" => SessionDescription,
    "call-direct.sample.json" => Call,
    "call-ice-end.sample.json" => IceCandidate,
    "call-ice.sample.json" => IceCandidate,
    "call-move-request.sample.json" => CallMoveRequest,
    "call-participant-update-request.sample.json" => CallParticipantUpdate,
    "call-session.sample.json" => CallSession,
    "call-snapshot-inactive.sample.json" => CallSnapshot,
    "call.sample.json" => Call,
    "channel-call-inactive.sample.json" => Channel,
    "channel-call.sample.json" => Channel,
    "attachment-video.sample.json" => Attachment,
    "auth-bootstrap-response.sample.json" => BootstrapResponse,
    "auth-login-request.sample.json" => LoginRequest,
    "auth-recover-confirm-request.sample.json" => RecoverConfirmRequest,
    "auth-recover-request.sample.json" => RecoverRequest,
    "auth-registration-request.sample.json" => RegistrationRequest,
    "block.sample.json" => Block,
    "blocks-response.sample.json" => BlocksResponse,
    "channel-create-request.sample.json" => ChannelCreateRequest,
    "channel-update-request.null-call-limit.sample.json" => ChannelUpdateRequest,
    "channel-update-request.sample.json" => ChannelUpdateRequest,
    "channel-list.sample.json" => ChannelsResponse,
    "channel.sample.json" => Channel,
    "contact-create-request.sample.json" => ContactCreateRequest,
    "contact-event-accept.sample.json" => ContactEvent,
    "contact-event-remove.sample.json" => ContactEvent,
    "contact-event.sample.json" => ContactEvent,
    "contact.sample.json" => Contact,
    "contacts-response.sample.json" => ContactsResponse,
    "device-key-registration.sample.json" => DeviceKeyRegistration,
    "device-key-response.sample.json" => DeviceKeyCreated,
    "device-keys-response.sample.json" => DeviceKeysResponse,
    "discover-response.sample.json" => DiscoverResponse,
    "dm-conversation-pointer-request.sample.json" => ConversationPointer,
    "dm-conversation-request.sample.json" => DmConversation,
    "dm-conversation.sample.json" => DmConversation,
    "dm-conversations-response.sample.json" => DmConversationsResponse,
    "dm-settings-update-request.sample.json" => DmSettingsUpdate,
    "dm-settings.sample.json" => DmSettings,
    "dm-message-create-request.sample.json" => DmMessageCreate,
    "follow-create-request.sample.json" => FollowCreateRequest,
    "follow.sample.json" => Follow,
    "follows-response.sample.json" => FollowsResponse,
    "group-create-request.sample.json" => GroupCreateRequest,
    "group-membership.sample.json" => Group,
    "group-pointer-request.sample.json" => GroupPointerRequest,
    "group-pointer.sample.json" => GroupPointer,
    "group-pointers-response.sample.json" => GroupPointersResponse,
    "group-update-request.sample.json" => GroupUpdateRequest,
    "group-update-request.null-avatar.sample.json" => GroupUpdateRequest,
    "group.sample.json" => Group,
    "guest-claim-request.sample.json" => GuestClaimRequest,
    "guest-create-request.sample.json" => GuestCreateRequest,
    "guest-upgrade-response.sample.json" => GuestUpgradeResponse,
    "invite-create-request.sample.json" => InviteCreateRequest,
    "invite.sample.json" => Invite,
    "invites-page.sample.json" => Paged<Invite>,
    "join-create-request.empty.sample.json" => JoinCreate,
    "join-create-request.sample.json" => JoinCreate,
    "join-requests-page.sample.json" => Paged<JoinRequest>,
    "join-request.sample.json" => JoinRequest,
    "member.sample.json" => Member,
    "message-article.sample.json" => Message,
    "message-create-request.sample.json" => MessageCreate,
    "message-update-article-request.sample.json" => MessageUpdate,
    "message-update-request.sample.json" => MessageUpdate,
    "message.sample.json" => Message,
    "messages-page.sample.json" => MessagesPage,
    "notification-setting.sample.json" => NotificationSetting,
    "notification-settings-response.sample.json" => NotificationSettingsResponse,
    "notification-missed-call.sample.json" => Notification,
    "notification.sample.json" => Notification,
    "notifications-delivery.sample.json" => Delivery,
    "notifications-endpoints-response.sample.json" => EndpointsResponse,
    "notifications-mark-request.empty.sample.json" => NotificationsMarkRequest,
    "notifications-mark-request.sample.json" => NotificationsMarkRequest,
    "notifications-mark-response.sample.json" => NotificationsMarkResponse,
    "notifications-response.sample.json" => NotificationsResponse,
    "notifications-webhook-registration.sample.json" => EndpointRegistration,
    "presence-update-request.sample.json" => PresenceUpdate,
    "presence.sample.json" => Presence,
    "privacy-settings-update-request.sample.json" => PrivacyUpdate,
    "privacy-settings.sample.json" => PrivacySettings,
    "problem-details.sample.json" => ProblemDetails,
    "provider-discovery.sample.json" => DiscoveryDocument,
    "provider-discovery.http-icon.sample.json" => DiscoveryDocument,
    "providers-response.sample.json" => ProvidersResponse,
    "push-payload-call.sample.json" => PushPayload,
    "push-payload.sample.json" => PushPayload,
    "push-public-key-response.sample.json" => PushPublicKey,
    "push-subscribe-request.sample.json" => PushSubscribeRequest,
    "reaction-put-request.empty.sample.json" => ReactionPut,
    "reaction-put-request.sample.json" => ReactionPut,
    "reaction.sample.json" => Reaction,
    "read-markers-response.sample.json" => ReadMarkersResponse,
    "read-markers-update-request.sample.json" => ReadMarkersUpdateRequest,
    "tiers-response.sample.json" => TiersResponse,
    "user-keys-response.sample.json" => UserKeysResponse,
    "user-profile.sample.json" => UserProfile,
}

/// The samples the spec marks invalid, each refused by a test below (the
/// call samples' in `calls.rs`, the contact events' in `contacts.rs`, the
/// blocks and DM-consent ones in `blocks_consent.rs`, the recovery ones in
/// `recovery.rs`).
const INVALID: &[&str] = &[
    "auth-recover-confirm-request.no-token.invalid.json",
    "auth-recover-request.actor-handle.invalid.json",
    "auth-recover-request.uppercase-handle.invalid.json",
    "block.no-user.invalid.json",
    "call-participant-update-request.empty.invalid.json",
    "call.channel-ringing.invalid.json",
    "channel-update-request.zero-call-limit.invalid.json",
    "channel.text-with-call.invalid.json",
    "contact-event.no-to.invalid.json",
    "contact-event.unknown-action.invalid.json",
    "device-key-registration.spki.invalid.json",
    "dm-conversation.unknown-consent.invalid.json",
    "dm-message-create-request.reference-not-reply.invalid.json",
    "dm-settings-update-request.missing-others.invalid.json",
    "dm-settings-update-request.public.invalid.json",
    "group-update-request.http-avatar.invalid.json",
    "join-create-request.null-message.invalid.json",
    "notifications-mark-request.non-string-id.invalid.json",
    "notifications-mark-request.null-ids.invalid.json",
    "presence-update-request.offline.invalid.json",
    "push-payload.long-body.invalid.json",
    "reaction-put-request.http-image.invalid.json",
];

/// The errors of `instance` against `schemas/v0.1/<name>`.
fn schema_errors(name: &str, instance: &Value) -> Vec<String> {
    let path = spec_dir().join("schemas/v0.1").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    let schema: Value = serde_json::from_str(&text).unwrap();
    errors_against(name, &schema, instance)
}

/// Samples validated against their schema, each with that schema's file.
const SCHEMA_CHECKED: &[(&str, &str)] = &[
    ("channel-list.sample.json", "channel-list.json"),
    ("invites-page.sample.json", "invites-page.json"),
    (
        "join-create-request.empty.sample.json",
        "join-create-request.json",
    ),
    (
        "join-create-request.sample.json",
        "join-create-request.json",
    ),
    ("join-requests-page.sample.json", "join-requests-page.json"),
    (
        "notifications-mark-request.empty.sample.json",
        "notifications-mark-request.json",
    ),
    (
        "notifications-mark-request.sample.json",
        "notifications-mark-request.json",
    ),
    (
        "reaction-put-request.sample.json",
        "reaction-put-request.json",
    ),
    (
        "reaction-put-request.empty.sample.json",
        "reaction-put-request.json",
    ),
];

#[test]
fn schema_checked_samples_validate() {
    let failures: Vec<String> = SCHEMA_CHECKED
        .iter()
        .flat_map(|(sample, schema)| {
            let instance: Value = serde_json::from_str(&read(sample)).unwrap();
            schema_errors(schema, &instance)
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The channel list has no `page` (§5.5), so it is not a `Paged<Channel>`,
/// and both the schema and the type require `items`.
#[test]
fn the_channel_list_is_not_a_page() {
    let list = read("channel-list.sample.json");
    assert!(serde_json::from_str::<Paged<Channel>>(&list).is_err());
    assert!(!schema_errors("channel-list.json", &json!({})).is_empty());
    assert!(serde_json::from_value::<ChannelsResponse>(json!({})).is_err());
}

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

/// The schema refuses an `http` group avatar. As for a reaction's image,
/// the type keeps it a plain string and the provider checks it (§5.5,
/// *Setting a group's avatar*), so the sample decodes but fails validation.
#[test]
fn an_http_group_avatar_is_refused_by_the_schema() {
    let text = read("group-update-request.http-avatar.invalid.json");
    let update: GroupUpdateRequest = serde_json::from_str(&text).unwrap();
    assert!(matches!(update.avatar, Patch::Set(_)));
    let instance: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors("group-update-request.json", &instance).is_empty());
}

/// `"avatar": null` clears a group's avatar, and an absent one keeps it.
#[test]
fn a_null_group_avatar_clears_it() {
    let text = read("group-update-request.null-avatar.sample.json");
    let update: GroupUpdateRequest = serde_json::from_str(&text).unwrap();
    assert_eq!(update.avatar, Patch::Clear);
    let instance: Value = serde_json::from_str(&text).unwrap();
    assert!(schema_errors("group-update-request.json", &instance).is_empty());
    let update: GroupUpdateRequest =
        serde_json::from_str(&read("group-update-request.sample.json")).unwrap();
    assert!(matches!(update.avatar, Patch::Set(_)));
    assert_eq!(GroupUpdateRequest::default().avatar, Patch::Keep);
}

/// A reader keeps a document whose `icon` is not `https`, and ignores the
/// icon (§3.1); an `https` one is read.
#[test]
fn a_non_https_provider_icon_is_ignored() {
    let doc: DiscoveryDocument =
        serde_json::from_str(&read("provider-discovery.http-icon.sample.json")).unwrap();
    assert!(doc.provider.icon.is_some());
    assert_eq!(doc.provider.https_icon(), None);
    let doc: DiscoveryDocument =
        serde_json::from_str(&read("provider-discovery.sample.json")).unwrap();
    assert!(doc.provider.https_icon().is_some());
    let mut bad: Value = serde_json::from_str(&read("provider-discovery.sample.json")).unwrap();
    for icon in [json!(5), json!({"url": "https://a.com/i.png"}), Value::Null] {
        bad["provider"]["icon"] = icon.clone();
        let doc: DiscoveryDocument = serde_json::from_value(bad.clone())
            .unwrap_or_else(|e| panic!("icon {icon} rejects the document: {e}"));
        assert_eq!(doc.provider.icon, None, "{icon}");
    }
}

/// The schema refuses a push preview over 120 code points (§10.3,
/// lost-conn/ofscp#49), and for that alone. The type decodes it: the bound
/// is the sender's to keep (the server's `push/preview.rs`).
#[test]
fn a_push_preview_over_120_characters_is_refused_by_the_schema() {
    let text = read("push-payload.long-body.invalid.json");
    let mut payload: PushPayload = serde_json::from_str(&text).unwrap();
    for (c, n, ok) in [
        ('x', 121, false),
        ('x', 120, true),
        ('\u{1f600}', 120, true),
    ] {
        payload.body = c.to_string().repeat(n);
        let instance = serde_json::to_value(&payload).unwrap();
        let errors = schema_errors("push-payload.json", &instance);
        assert_eq!(errors.is_empty(), ok, "{n} of {c}: {errors:?}");
    }
    let sample: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors("push-payload.json", &sample).is_empty());
}

/// The schema refuses a DM whose reference is not a reply (§7.4,
/// lost-conn/ofscp#48), and for that alone. The type decodes it, as
/// `DmMessageCreate`'s docs warn: the server checks the reference's type.
#[test]
fn a_dm_reference_that_is_not_a_reply_is_refused_by_the_schema() {
    let schema = "dm-message-create-request.json";
    let text = read("dm-message-create-request.reference-not-reply.invalid.json");
    let mut instance: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors(schema, &instance).is_empty());
    let decoded: DmMessageCreate = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded.reference.unwrap().kind.as_str(), "message");

    instance["reference"]["type"] = json!("reply");
    let errors = schema_errors(schema, &instance);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// Valid shapes the spec has no sample for: an empty channel list, and
/// reaction bodies with only an image or with both fields (§7.1: each is
/// optional and independent). Each passes the schema and round-trips.
#[test]
fn unsampled_valid_shapes_validate_and_round_trip() {
    let list = json!({ "items": [] });
    assert!(schema_errors("channel-list.json", &list).is_empty());
    let decoded: ChannelsResponse = serde_json::from_value(list.clone()).unwrap();
    assert!(decoded.items.is_empty());
    assert_eq!(serde_json::to_value(&decoded).unwrap(), list);

    for body in [
        json!({ "image": "https://cdn.example/party.png" }),
        json!({ "unicode": "🎉", "image": "https://cdn.example/party.png" }),
    ] {
        assert!(
            schema_errors("reaction-put-request.json", &body).is_empty(),
            "{body} fails the schema"
        );
        let decoded: ReactionPut = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), body);
    }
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

/// The listings of §5.6 and §5.7 are `Paged` as they are
/// (lost-conn/ofscp#44): an invite needs no token, and both `items` and
/// `page` are required.
#[test]
fn invite_and_join_request_listings_are_pages() {
    let invites: Paged<Invite> = serde_json::from_str(&read("invites-page.sample.json")).unwrap();
    assert_eq!(invites.items.len(), 2);
    assert!(invites.items.iter().all(|i| i.token.is_none()));
    assert_eq!(
        invites.page.next_cursor.as_deref(),
        Some("opaqueNextCursor")
    );
    assert_eq!(invites.page.prev_cursor, None);
    let requests: Paged<JoinRequest> =
        serde_json::from_str(&read("join-requests-page.sample.json")).unwrap();
    assert_eq!(requests.items.len(), 2);
    assert_eq!(requests.page, Page::default());

    let empty = json!({ "items": [], "page": {} });
    let page = Paged::<JoinRequest> {
        items: vec![],
        page: Page::default(),
    };
    assert_eq!(serde_json::to_value(&page).unwrap(), empty);
    for schema in ["invites-page.json", "join-requests-page.json"] {
        assert!(schema_errors(schema, &empty).is_empty(), "{schema}");
        for bad in [json!({ "items": [] }), json!({ "page": {} })] {
            assert!(!schema_errors(schema, &bad).is_empty(), "{schema}: {bad}");
            assert!(serde_json::from_value::<Paged<Invite>>(bad.clone()).is_err());
            assert!(serde_json::from_value::<Paged<JoinRequest>>(bad).is_err());
        }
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

#[test]
fn setting_yourself_offline_is_refused() {
    let text = read("presence-update-request.offline.invalid.json");
    assert!(serde_json::from_str::<PresenceUpdate>(&text).is_err());
}

/// The shape is valid; the key is a DER `SubjectPublicKeyInfo`, not the raw
/// 32 bytes, so decoding it as a key refuses it (§4.3.2).
#[test]
fn a_der_public_key_is_refused() {
    let reg: DeviceKeyRegistration =
        serde_json::from_str(&read("device-key-registration.spki.invalid.json")).unwrap();
    assert!(decode_public_key(&reg.public_key).is_err());
    let good: DeviceKeyRegistration =
        serde_json::from_str(&read("device-key-registration.sample.json")).unwrap();
    assert!(decode_public_key(&good.public_key).is_ok());
}

/// A new REST sample in the spec fails this test until it is given a type
/// above, so none is skipped silently.
#[test]
fn every_rest_sample_is_covered() {
    let dir = tests_dir();
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| {
        panic!(
            "cannot list {} ({e}); clone lost-conn/ofscp beside this repo or set OFSCP_SPEC_DIR",
            dir.display()
        )
    });
    let on_disk: BTreeSet<String> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".sample.json") || n.ends_with(".invalid.json"))
        .filter(|n| !n.starts_with("ws-"))
        .collect();
    let covered: BTreeSet<String> = [REST, INVALID]
        .concat()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let missing: Vec<_> = on_disk.difference(&covered).collect();
    assert!(missing.is_empty(), "samples without a type: {missing:?}");
    let gone: Vec<_> = covered.difference(&on_disk).collect();
    assert!(gone.is_empty(), "covered samples not in the spec: {gone:?}");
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

/// An array is not an object, though a derived struct would read one.
#[test]
fn nested_objects_are_not_read_from_arrays() {
    use ofscp_core::wire::{Attachment, Content, MessageCreate, RoleDefinition};
    use serde_json::json;

    let read = |field: &str, value: serde_json::Value| {
        let mut body = json!({"content": {"text": "x", "mime": "text/plain"}});
        body[field] = value;
        serde_json::from_value::<MessageCreate>(body)
    };
    for (field, object, array) in [
        (
            "content",
            json!({"text": "x", "mime": "text/plain"}),
            json!(["x", "text/plain"]),
        ),
        (
            "reference",
            json!({"type": "reply", "id": "msg_1"}),
            json!(["reply", "msg_1", "a.com"]),
        ),
        (
            "metadata",
            json!([{"schema": "https://a.com/s", "version": "1", "data": 1}]),
            json!([["https://a.com/s", "1", 1]]),
        ),
        (
            "attachments",
            json!([{"id": "att_1", "mime": "a/b", "url": "https://a.com/1", "size": 1}]),
            json!([["att_1", "a/b", "https://a.com/1", 1]]),
        ),
    ] {
        assert!(read(field, object).is_ok(), "{field}");
        assert!(read(field, array.clone()).is_err(), "{array}");
    }
    let thumbnail = ["att_2", "a/b", "https://a.com/2"];
    let full = json!([
        "att_1",
        "a/b",
        "https://a.com/1",
        1,
        null,
        null,
        null,
        null,
        null,
        null,
        null
    ]);
    assert!(serde_json::from_value::<Attachment>(full).is_err());
    let nested = json!({"id": "att_1", "mime": "a/b", "url": "https://a.com/1", "size": 1,
                        "thumbnail": thumbnail});
    assert!(serde_json::from_value::<Attachment>(nested).is_err());
    assert!(serde_json::from_str::<Content>(r#"["x", "text/plain"]"#).is_err());
    let role = json!(["editor", "Editor", "#fff"]);
    assert!(serde_json::from_value::<RoleDefinition>(role).is_err());
}
