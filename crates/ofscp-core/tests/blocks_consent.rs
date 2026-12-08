//! Blocking (§6.8) and DM consent (§6.9): every spec sample is checked
//! against the spec's own schema as well as its type, so the two agree on
//! what is valid. `roundtrip.rs` round-trips the valid samples; this file
//! validates them and refuses the invalid ones. A missing spec fails these
//! tests; they never silently skip.

mod common;

use common::{errors_against, spec_dir};
use ofscp_core::wire::{
    Block, BlocksResponse, DiscoveryDocument, DmAllow, DmConsent, DmConversation, DmOthers,
    DmSettings, DmSettingsUpdate, SetDmAllow, SetDmOthers,
};
use serde_json::{Value, json};

fn sample(name: &str) -> Value {
    let path = spec_dir().join("tests").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// The errors of `instance` against `schemas/v0.1/<schema>`.
fn schema_errors(schema: &str, instance: &Value) -> Vec<String> {
    let path = spec_dir().join("schemas/v0.1").join(schema);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    let schema_value: Value = serde_json::from_str(&text).unwrap();
    errors_against(schema, &schema_value, instance)
}

/// Each valid sample passes its schema (as the spec's own
/// `validate-schemas.mjs` checks).
#[test]
fn valid_samples_pass_their_schemas() {
    for (name, schema) in [
        ("block.sample.json", "block.json"),
        ("blocks-response.sample.json", "blocks-response.json"),
        ("dm-settings.sample.json", "dm-settings.json"),
        (
            "dm-settings-update-request.sample.json",
            "dm-settings-update-request.json",
        ),
        (
            "dm-conversation-request.sample.json",
            "dm-conversation.json",
        ),
        ("provider-discovery.sample.json", "provider-discovery.json"),
    ] {
        let errors = schema_errors(schema, &sample(name));
        assert_eq!(errors, Vec::<String>::new(), "{name}");
    }
}

/// The samples decode to the values they spell.
#[test]
fn valid_samples_decode_to_what_they_say() {
    let block: Block = serde_json::from_value(sample("block.sample.json")).unwrap();
    assert_eq!(block.user.to_string(), "spammer@b.com");

    let blocks: BlocksResponse =
        serde_json::from_value(sample("blocks-response.sample.json")).unwrap();
    let users: Vec<String> = blocks.blocks.iter().map(|b| b.user.to_string()).collect();
    assert_eq!(users, ["spammer@b.com", "troll@a.com"]);

    let settings: DmSettings = serde_json::from_value(sample("dm-settings.sample.json")).unwrap();
    assert_eq!(settings.allow, DmAllow::SharedGroups);
    assert_eq!(settings.others, DmOthers::Requests);

    let update: DmSettingsUpdate =
        serde_json::from_value(sample("dm-settings-update-request.sample.json")).unwrap();
    assert_eq!(update.allow, SetDmAllow::Contacts);
    assert_eq!(update.others, SetDmOthers::Refuse);
    assert_eq!(update.metadata, None);

    let conv: DmConversation =
        serde_json::from_value(sample("dm-conversation-request.sample.json")).unwrap();
    assert_eq!(conv.consent, Some(DmConsent::Request));
    assert_eq!(conv.consent_or_default(), DmConsent::Request);

    let doc: DiscoveryDocument =
        serde_json::from_value(sample("provider-discovery.sample.json")).unwrap();
    assert_eq!(doc.capabilities.blocking, Some(true));
    assert_eq!(doc.capabilities.dm_consent, Some(true));
}

/// A conversation without `consent`, as a provider without DM consent
/// serves it, reads as `accepted` (§6.9) and re-encodes without it.
#[test]
fn a_missing_consent_reads_as_accepted() {
    let value = sample("dm-conversation.sample.json");
    assert!(value.get("consent").is_none());
    let conv: DmConversation = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(conv.consent, None);
    assert_eq!(conv.consent_or_default(), DmConsent::Accepted);
    assert_eq!(serde_json::to_value(&conv).unwrap(), value);
}

/// A Block without `user` is refused by the schema and by the type alike.
#[test]
fn a_block_without_user_is_refused() {
    let bad = sample("block.no-user.invalid.json");
    assert_eq!(
        bad,
        json!({ "createdAt": "2026-01-03T10:00:00Z", "metadata": [] })
    );
    assert!(!schema_errors("block.json", &bad).is_empty());
    assert!(serde_json::from_value::<Block>(bad).is_err());
}

/// A settings update is a full replace: without `others` it is refused by
/// the schema and by the type alike (§6.9, `400`).
#[test]
fn a_settings_update_without_others_is_refused() {
    let bad = sample("dm-settings-update-request.missing-others.invalid.json");
    assert_eq!(bad, json!({ "allow": "contacts" }));
    assert!(!schema_errors("dm-settings-update-request.json", &bad).is_empty());
    assert!(serde_json::from_value::<DmSettingsUpdate>(bad).is_err());
}

/// `public` is a visibility (§6.1), not an `allow` value: the schema and
/// the closed request type both refuse it (§6.9, `400`).
#[test]
fn a_settings_update_allowing_public_is_refused() {
    let bad = sample("dm-settings-update-request.public.invalid.json");
    assert_eq!(bad, json!({ "allow": "public", "others": "requests" }));
    assert!(!schema_errors("dm-settings-update-request.json", &bad).is_empty());
    assert!(serde_json::from_value::<DmSettingsUpdate>(bad).is_err());
}

/// A consent state the spec does not define is refused by the schema. The
/// type keeps it as an unknown value (§2.3: open enums decode what a later
/// version may add), so a client must decide how to show it itself:
/// `is_known` is false here and true for every defined state.
#[test]
fn an_unknown_consent_is_refused() {
    let bad = sample("dm-conversation.unknown-consent.invalid.json");
    assert_eq!(bad["consent"], "blocked");
    assert!(!schema_errors("dm-conversation.json", &bad).is_empty());
    let conv: DmConversation = serde_json::from_value(bad).unwrap();
    let consent = conv.consent.unwrap();
    assert_eq!(consent, DmConsent::Other("blocked".to_owned()));
    assert!(!consent.is_known());
    for known in [DmConsent::Accepted, DmConsent::Request, DmConsent::Declined] {
        assert!(known.is_known());
    }
}
