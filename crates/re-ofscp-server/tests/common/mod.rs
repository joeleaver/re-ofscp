//! Shared helpers for integration tests.
#![allow(dead_code)]

pub mod accounts;
pub mod admin;
pub mod contacts;
pub mod follows;
pub mod gated;
pub mod groups;
pub mod guests;
pub mod harness;
pub mod invites;
pub mod joins;
pub mod json_text;
pub mod key_setup;
pub mod known;
pub mod known_run;
pub mod legacy;
pub mod lost;
pub mod media;
pub mod members;
pub mod messages;
pub mod my_groups;
pub mod notifications;
pub mod presence;
pub mod profiles;
pub mod protocol;
pub mod protocol_judge;
pub mod protocol_table;
pub mod proxy;
pub mod push;
pub mod races;
pub mod read_markers;
pub mod remote_peer;
pub mod rhypedb;
pub mod stall;
pub mod upgrade;
pub mod ws;

use std::path::PathBuf;

/// `PROVIDER_SIGNING_KEY` in tests (bytes 32..64).
pub const PROVIDER_SIGNING_KEY: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

/// `DB_QUERY_BUDGET_MS` in tests: the query budget the test database is
/// started with (`rhypedb.rs`), rhypedb's default.
pub const DB_QUERY_BUDGET_MS: &str = "30000";

/// The sibling `ofscp` spec checkout (`OFSCP_SPEC_DIR` overrides). CI clones
/// `lost-conn/ofscp` beside this repository. Missing → the test fails, never
/// silently skips.
pub fn spec_dir() -> PathBuf {
    std::env::var_os("OFSCP_SPEC_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../ofscp"),
        PathBuf::from,
    )
}

/// Read and parse a JSON file from the spec's `tests/` directory.
pub fn spec_json(name: &str) -> serde_json::Value {
    let path = spec_dir().join("tests").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({e}); clone lost-conn/ofscp beside this repo or set OFSCP_SPEC_DIR",
            path.display()
        )
    });
    serde_json::from_str(&text).unwrap()
}

/// Decode lowercase/uppercase hex.
pub fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The test signing key from the spec vectors.
pub fn vector_key(v: &serde_json::Value) -> ed25519_dalek::SigningKey {
    let seed: [u8; 32] = hex(v["key"]["seed_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

/// Where the spec's schemas say they live (their `$id` base).
pub const SCHEMA_ID_BASE: &str = "https://example.invalid/ofscp/schemas/v0.1/";

/// Resolves the spec's relative `$ref`s to files in the sibling checkout.
struct SpecRetriever;

impl jsonschema::Retrieve for SpecRetriever {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
        let rel = uri
            .as_str()
            .strip_prefix(SCHEMA_ID_BASE)
            .ok_or_else(|| format!("unexpected schema uri {uri}"))?;
        let path = spec_dir().join("schemas/v0.1").join(rel);
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }
}

/// A validator for `schemas/v0.1/<name>` from the spec checkout.
pub fn schema(name: &str) -> jsonschema::Validator {
    let path = spec_dir().join("schemas/v0.1").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    schema_value(value)
}

/// A validator for a schema given inline; its relative `$ref`s resolve
/// against its `$id` to files in the spec checkout.
pub fn schema_value(value: serde_json::Value) -> jsonschema::Validator {
    jsonschema::options()
        .should_validate_formats(true)
        .with_retriever(SpecRetriever)
        .build(&value)
        .unwrap_or_else(|e| panic!("schema {} does not compile: {e}", value["$id"]))
}

/// Panic with every validation error if `instance` does not match.
pub fn assert_valid(validator: &jsonschema::Validator, instance: &serde_json::Value) {
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{instance}\n{}", errors.join("\n"));
}
