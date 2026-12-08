//! `ErrorCode::REGISTRY` is the spec's §7.3 errorCode registry: the table is
//! read from the spec checkout (`spec_dir`), so a code the spec adds or a
//! status it changes fails here until ofscp-core follows. A missing spec
//! fails this test; it never silently skips.

#[path = "common/spec_dir.rs"]
mod spec_dir;

use ofscp_core::wire::ErrorCode;
use spec_dir::spec_dir;

/// The line that opens the §7.3 registry table.
const REGISTRY_MARKER: &str = "**Error code registry (Normative).**";

/// The `(errorCode, status)` rows of the §7.3 registry table, in order.
fn spec_registry() -> Vec<(String, u16)> {
    let path = spec_dir().join("docs/ofscp_spec.md");
    let spec = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read the spec at {}: {e}", path.display()));
    let section = spec
        .split_once("### 7.3.")
        .and_then(|(_, rest)| rest.split_once(REGISTRY_MARKER))
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("no §7.3 registry table in {}", path.display()));
    let rows: Vec<(String, u16)> = section
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .filter_map(|line| {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            let status = cells.first()?.parse::<u16>().ok()?;
            let code = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
            Some((code.to_owned(), status))
        })
        .collect();
    assert!(!rows.is_empty(), "the §7.3 registry table has no rows");
    rows
}

#[test]
fn registry_matches_the_spec_table() {
    let mut spec = spec_registry();
    let mut ours: Vec<(String, u16)> = ErrorCode::REGISTRY
        .iter()
        .map(|c| {
            let status = c
                .status()
                .unwrap_or_else(|| panic!("{} has no status", c.as_str()));
            (c.as_str().to_owned(), status)
        })
        .collect();
    spec.sort();
    ours.sort();
    assert_eq!(ours, spec, "ErrorCode::REGISTRY differs from spec §7.3");
}

#[test]
fn every_spec_code_decodes_as_known() {
    for (code, status) in spec_registry() {
        let c = ErrorCode::from(code.as_str());
        assert!(c.is_known(), "{code} decodes as Other");
        assert_eq!(c.status(), Some(status), "{code}");
    }
}
