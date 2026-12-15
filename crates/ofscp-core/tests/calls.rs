//! The spec's invalid call samples (§9), refused where a provider reads or
//! writes them. The round trip of the valid ones is in `roundtrip.rs`.

use std::num::NonZeroU32;

use ofscp_core::wire::{
    Call, CallParticipantUpdate, Channel, ChannelType, ChannelUpdateRequest, Patch,
};
use serde_json::{Value, json};

mod common;

use common::{errors_against, spec_dir};

fn read(name: &str) -> String {
    let path = spec_dir().join("tests").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({e}); clone lost-conn/ofscp beside this repo or set OFSCP_SPEC_DIR",
            path.display()
        )
    })
}

fn schema_errors(name: &str, instance: &Value) -> Vec<String> {
    let path = spec_dir().join("schemas/v0.1").join(name);
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    errors_against(name, &schema, instance)
}

/// A channel call is always `active` (§9.2): the type refuses a ringing
/// one, and the same call `active` decodes.
#[test]
fn a_ringing_channel_call_is_refused() {
    let text = read("call.channel-ringing.invalid.json");
    let mut instance: Value = serde_json::from_str(&text).unwrap();
    let call_schema = json!({
        "$id": "https://example.invalid/ofscp/schemas/v0.1/call-object.json",
        "$ref": "./defs/calls.json#/$defs/Call"
    });
    assert!(!errors_against("Call", &call_schema, &instance).is_empty());
    assert!(serde_json::from_str::<Call>(&text).is_err());
    instance["state"] = json!("active");
    assert!(serde_json::from_value::<Call>(instance).is_ok());
}

/// A call's `limits.maxParticipants` may be 1, from a channel's
/// `callLimit` of 1 (§9.2, lost-conn/ofscp#80): the schema and the type both
/// take it, though a topology's caps stay at least 2.
#[test]
fn a_call_limited_to_one_participant_is_read() {
    let text = read("call-call-limit-1.sample.json");
    let instance: Value = serde_json::from_str(&text).unwrap();
    let call_schema = json!({
        "$id": "https://example.invalid/ofscp/schemas/v0.1/call-object.json",
        "$ref": "./defs/calls.json#/$defs/Call"
    });
    let errors = errors_against("Call", &call_schema, &instance);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let call: Call = serde_json::from_str(&text).unwrap();
    assert_eq!(call.limits.max_participants, 1);
}

/// A moderation update sets at least one of its two fields (§9.6).
#[test]
fn an_empty_moderation_update_is_refused() {
    let text = read("call-participant-update-request.empty.invalid.json");
    let instance: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors("call-participant-update-request.json", &instance).is_empty());
    for bad in [
        text.as_str(),
        "[]",
        "null",
        r#"{"serverMuted":null}"#,
        r#"{"other":true}"#,
    ] {
        assert!(
            serde_json::from_str::<CallParticipantUpdate>(bad).is_err(),
            "{bad}"
        );
    }
    let one: CallParticipantUpdate = serde_json::from_str(r#"{"serverDeafened":true}"#).unwrap();
    assert_eq!(one.server_deafened, Some(true));
}

/// A call limit is at least 1, and `null` removes it (§9.6).
#[test]
fn a_zero_call_limit_is_refused_and_null_clears() {
    let text = read("channel-update-request.zero-call-limit.invalid.json");
    let instance: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors("channel-update-request.json", &instance).is_empty());
    assert!(serde_json::from_str::<ChannelUpdateRequest>(&text).is_err());
    let clear: ChannelUpdateRequest =
        serde_json::from_str(&read("channel-update-request.null-call-limit.sample.json")).unwrap();
    assert_eq!(clear.call_limit, Patch::Clear);
    let set: ChannelUpdateRequest = serde_json::from_str(r#"{"callLimit":4}"#).unwrap();
    assert_eq!(set.call_limit, Patch::Set(NonZeroU32::new(4).unwrap()));
}

/// A `text` channel carries no call summary (§9.6). The schema refuses
/// one; the type reads it (a reader tolerates it), and the server never
/// writes one (`model::to_wire` sets `call` on `call` channels only).
#[test]
fn a_text_channel_with_a_call_is_refused_by_the_schema() {
    let text = read("channel.text-with-call.invalid.json");
    let mut instance: Value = serde_json::from_str(&text).unwrap();
    assert!(!schema_errors("channel.json", &instance).is_empty());
    let channel: Channel = serde_json::from_str(&text).unwrap();
    assert_eq!(channel.kind, ChannelType::Text);
    instance.as_object_mut().unwrap().remove("call");
    let errors = schema_errors("channel.json", &instance);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}
