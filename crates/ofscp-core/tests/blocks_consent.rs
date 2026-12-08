//! Blocks (§6.8) and DM consent (§6.9): every spec sample is checked
//! against its own schema as well as its type, so the two agree on what is
//! valid. A missing spec fails these tests; they never silently skip.

mod common;

use common::{errors_against, spec_dir};
use ofscp_core::wire::{
    Block, BlocksResponse, DmConsent, DmConversation, DmSettings, DmSettingsUpdate,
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
    let parsed: Value = serde_json::from_str(&text).unwrap();
    errors_against(schema, &parsed, instance)
}

/// Each valid sample passes its schema (the round trip is `roundtrip.rs`'s).
#[test]
fn every_sample_passes_its_schema() {
    for (name, schema) in [
        ("block.sample.json", "block.json"),
        ("blocks-response.sample.json", "blocks-response.json"),
        (
            "dm-conversation-request.sample.json",
            "dm-conversation.json",
        ),
        ("dm-settings.sample.json", "dm-settings.json"),
        (
            "dm-settings-update-request.sample.json",
            "dm-settings-update-request.json",
        ),
    ] {
        let errors = schema_errors(schema, &sample(name));
        assert!(errors.is_empty(), "{name}: {}", errors.join("\n"));
    }
    let blocks: BlocksResponse =
        serde_json::from_value(sample("blocks-response.sample.json")).unwrap();
    assert_eq!(blocks.blocks.len(), 2);
    let request: DmConversation =
        serde_json::from_value(sample("dm-conversation-request.sample.json")).unwrap();
    assert_eq!(request.consent, Some(DmConsent::Request));
}

/// A block without `user` is refused by the schema and by the type alike.
#[test]
fn a_block_without_a_user_is_refused() {
    let bad = sample("block.no-user.invalid.json");
    assert!(bad.get("user").is_none());
    assert!(!schema_errors("block.json", &bad).is_empty());
    assert!(serde_json::from_value::<Block>(bad).is_err());
}

/// A consent state the spec does not define is refused by the schema. The
/// type keeps it as an unknown value (§2.3: open enums decode what a later
/// version may add), so a client must not read it as any known state.
#[test]
fn an_unknown_consent_state_is_refused_by_the_schema() {
    let bad = sample("dm-conversation.unknown-consent.invalid.json");
    assert_eq!(bad["consent"], json!("blocked"));
    assert!(!schema_errors("dm-conversation.json", &bad).is_empty());
    let conversation: DmConversation = serde_json::from_value(bad).unwrap();
    let consent = conversation.consent.unwrap();
    assert_eq!(consent, DmConsent::Other("blocked".to_owned()));
    assert!(!consent.is_known());
    for known in [DmConsent::Accepted, DmConsent::Request, DmConsent::Declined] {
        assert!(known.is_known());
    }
}

/// A settings update is a full replace (§6.9): one without `others`, or
/// with `allow: public` (a DM always has an authenticated sender), is
/// refused by the schema and by the type alike.
#[test]
fn an_incomplete_or_public_settings_update_is_refused() {
    for name in [
        "dm-settings-update-request.missing-others.invalid.json",
        "dm-settings-update-request.public.invalid.json",
    ] {
        let bad = sample(name);
        assert!(
            !schema_errors("dm-settings-update-request.json", &bad).is_empty(),
            "{name}: the schema accepted it"
        );
        assert!(
            serde_json::from_value::<DmSettingsUpdate>(bad).is_err(),
            "{name}: the type accepted it"
        );
    }
}

/// The settings answer requires `metadata` in the schema; the type reads a
/// missing list as empty (docs/decisions/0013) and always writes it.
#[test]
fn a_settings_answer_always_carries_metadata() {
    let settings: DmSettings =
        serde_json::from_value(json!({ "allow": "contacts", "others": "refuse" })).unwrap();
    let back = serde_json::to_value(&settings).unwrap();
    assert!(schema_errors("dm-settings.json", &back).is_empty());
    assert_eq!(back["metadata"], json!([]));
}
