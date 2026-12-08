//! Account recovery (§4.1.3): every spec sample is checked against the
//! spec's own schema as well as its type, so the two agree on what is
//! valid. `roundtrip.rs` round-trips the valid samples; this file validates
//! them and refuses the invalid ones. A missing spec fails these tests;
//! they never silently skip.

mod common;

use common::{errors_against, spec_dir};
use ofscp_core::actor::is_valid_handle;
use ofscp_core::wire::{DiscoveryDocument, RecoverConfirmRequest, RecoverRequest};
use serde_json::Value;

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

#[test]
fn valid_samples_pass_their_schemas_and_decode() {
    for (name, schema) in [
        (
            "auth-recover-request.sample.json",
            "auth-recover-request.json",
        ),
        (
            "auth-recover-confirm-request.sample.json",
            "auth-recover-confirm-request.json",
        ),
    ] {
        assert_eq!(
            schema_errors(schema, &sample(name)),
            Vec::<String>::new(),
            "{name}"
        );
    }
    let request: RecoverRequest =
        serde_json::from_value(sample("auth-recover-request.sample.json")).unwrap();
    assert_eq!(request.handle, "alice");
    assert!(is_valid_handle(&request.handle));

    let confirm: RecoverConfirmRequest =
        serde_json::from_value(sample("auth-recover-confirm-request.sample.json")).unwrap();
    assert_eq!(confirm.token, "rt_8kQ2vJxN4pZr7LmW3cYh5sTb");
    assert_eq!(confirm.new_password, "correct horse battery staple");
}

/// A handle that is an actor or not lowercase decodes as a string but is
/// refused by the schema and by `is_valid_handle`, the check a provider
/// makes before answering 400 (§4.1.3).
#[test]
fn invalid_handles_are_refused() {
    for name in [
        "auth-recover-request.actor-handle.invalid.json",
        "auth-recover-request.uppercase-handle.invalid.json",
    ] {
        let value = sample(name);
        assert!(
            !schema_errors("auth-recover-request.json", &value).is_empty(),
            "{name}"
        );
        let request: RecoverRequest = serde_json::from_value(value).unwrap();
        assert!(!is_valid_handle(&request.handle), "{name}");
    }
}

#[test]
fn a_confirm_without_a_token_is_refused() {
    let value = sample("auth-recover-confirm-request.no-token.invalid.json");
    assert!(!schema_errors("auth-recover-confirm-request.json", &value).is_empty());
    assert!(serde_json::from_value::<RecoverConfirmRequest>(value).is_err());
}

#[test]
fn discovery_carries_the_recovery_endpoint() {
    let doc: DiscoveryDocument =
        serde_json::from_value(sample("provider-discovery.sample.json")).unwrap();
    assert_eq!(
        doc.provider.authentication.recovery_endpoint.as_deref(),
        Some("https://social.example/api/auth/recover")
    );
}
