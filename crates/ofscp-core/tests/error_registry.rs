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

/// The `(errorCode, status)` rows of the §7.3 registry table, in order. Any
/// row that is not the header, the separator or a readable code row panics.
fn spec_registry() -> Vec<(String, u16)> {
    let path = spec_dir().join("docs/ofscp_spec.md");
    let spec = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read the spec at {}: {e}", path.display()));
    let section = spec
        .split_once("### 7.3.")
        .and_then(|(_, rest)| rest.split_once(REGISTRY_MARKER))
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("no §7.3 registry table in {}", path.display()));
    let mut table = section
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'));
    // The header row and the `|---|` separator under it carry no code.
    table.next().expect("the §7.3 registry table has no header");
    let rows: Vec<(String, u16)> = table
        .filter(|line| !line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ')))
        .map(|line| parse_row(line).unwrap_or_else(|| panic!("unreadable registry row: {line}")))
        .collect();
    assert!(!rows.is_empty(), "the §7.3 registry table has no rows");
    rows
}

/// `(errorCode, status)` from one row: a numeric status, then a single
/// backquoted code. Any other shape is refused, so a row written another
/// way fails the test rather than dropping out of the comparison.
fn parse_row(line: &str) -> Option<(String, u16)> {
    let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
    let status = cells.first()?.parse::<u16>().ok()?;
    let code = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
    let simple = !code.is_empty() && code.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    simple.then(|| (code.to_owned(), status))
}

#[test]
fn registry_matches_the_spec_table() {
    let spec = spec_registry();
    let ours: Vec<(String, u16)> = ErrorCode::REGISTRY
        .iter()
        .map(|c| {
            let status = c
                .status()
                .unwrap_or_else(|| panic!("{} has no status", c.as_str()));
            (c.as_str().to_owned(), status)
        })
        .collect();
    // Compared in order: REGISTRY follows the spec table's order.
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
