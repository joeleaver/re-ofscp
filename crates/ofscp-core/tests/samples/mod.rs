//! Reading the spec's samples and checking them against its schemas, for
//! the tests of `roundtrip.rs` and `request_bodies.rs`. Like `common`, a
//! missing spec fails the tests; they never silently skip.

use std::path::PathBuf;

use serde_json::Value;

use crate::common::{errors_against, spec_dir};

/// The spec's `tests/` directory.
pub fn tests_dir() -> PathBuf {
    spec_dir().join("tests")
}

/// The text of the sample `name`.
pub fn read(name: &str) -> String {
    let path = tests_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {} ({e}); clone lost-conn/ofscp beside this repo or set OFSCP_SPEC_DIR",
            path.display()
        )
    })
}

/// The errors of `instance` against `schemas/v0.1/<name>`.
pub fn schema_errors(name: &str, instance: &Value) -> Vec<String> {
    let path = spec_dir().join("schemas/v0.1").join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {} ({e})", path.display()));
    let schema: Value = serde_json::from_str(&text).unwrap();
    errors_against(name, &schema, instance)
}
