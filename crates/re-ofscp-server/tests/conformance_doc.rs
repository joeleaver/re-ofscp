//! `CONFORMANCE.md` stays true to the spec's §12 checklist and to the tree.
//!
//! Every §12 item has a row, in spec order, whose item text is the opening of
//! the spec's own and whose hash pins the item's whole text; every status is
//! one of the documented five, and no Done row names a session still working
//! on it; no table but the checklist's is stored, so no counts are (the
//! counts are printed from the rows by `print_summary`); and every file,
//! test function and decision record the evidence cites exists. When the
//! spec (the checkout CI clones) adds, drops or rewords any part of an
//! item, this goes red until the row has been re-checked.

mod common;

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const STATUSES: [&str; 5] = ["Done", "In progress", "Partial", "Missing", "N/A"];

/// Row-ID prefixes, one per §12 subsection that holds items, in spec order.
const PREFIXES: [&str; 5] = ["M", "S", "Y", "C", "CS"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// The §12 subsections that hold items: (heading, items), with `**` removed.
fn spec_checklist(spec: &str) -> Vec<(String, Vec<String>)> {
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut inside = false;
    for line in spec.lines() {
        if line.starts_with("## ") {
            inside = line.starts_with("## 12.");
            continue;
        }
        if !inside {
            continue;
        }
        if let Some(heading) = line.strip_prefix("### ") {
            sections.push((heading.replace("**", ""), Vec::new()));
        } else if let Some(item) = line.strip_prefix("- [ ] ") {
            let (_, items) = sections.last_mut().expect("a §12 item before any heading");
            items.push(item.replace("**", ""));
        } else {
            // §12 holds only headings, one-line items, rules and blank lines.
            // Anything else (a wrapped continuation of an item, another list
            // form, a deeper heading) would be dropped from the item text and
            // its hash, so a change there must be loud instead.
            assert!(
                line.trim().is_empty() || line.trim() == "---",
                "a §12 line this test does not understand: {line}"
            );
        }
    }
    sections.retain(|(_, items)| !items.is_empty());
    sections
}

struct Row {
    id: String,
    item: String,
    status: String,
    evidence: String,
    hash: String,
}

/// The first 12 hex digits of the SHA-256 of an item's text.
fn item_hash(item: &str) -> String {
    Sha256::digest(item.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The cells of a table row, or `None` for a line that is not one. Cells
/// hold no `|` (the spec's item openings and our evidence avoid it).
fn cells(line: &str) -> Option<Vec<String>> {
    let inner = line.strip_prefix("| ")?.strip_suffix(" |")?;
    Some(inner.split(" | ").map(str::to_owned).collect())
}

/// The `## Checklist` section of the document: (heading, rows).
fn doc_checklist(doc: &str) -> Vec<(String, Vec<Row>)> {
    let mut sections: Vec<(String, Vec<Row>)> = Vec::new();
    let mut inside = false;
    for line in doc.lines() {
        if line.starts_with("## ") {
            inside = line == "## Checklist";
            continue;
        }
        if !inside {
            continue;
        }
        if let Some(heading) = line.strip_prefix("### ") {
            sections.push((heading.to_owned(), Vec::new()));
            continue;
        }
        let Some(c) = cells(line) else { continue };
        if c[0] == "ID" || c[0].starts_with("---") {
            continue;
        }
        assert_eq!(c.len(), 5, "a checklist row has five cells: {line}");
        let (_, rows) = sections.last_mut().expect("a row before any heading");
        rows.push(Row {
            id: c[0].clone(),
            item: c[1].clone(),
            status: c[2].clone(),
            evidence: c[3].clone(),
            hash: c[4].trim_matches('`').to_owned(),
        });
    }
    sections
}

/// The table lines outside `## Checklist`. There must be none: the rows
/// are the only table, and counts stored anywhere in the file go wrong
/// when two PRs each move a row and merge cleanly.
fn tables_outside_checklist(doc: &str) -> Vec<&str> {
    let mut in_checklist = false;
    doc.lines()
        .filter(|line| {
            if line.starts_with("## ") {
                in_checklist = *line == "## Checklist";
                return false;
            }
            !in_checklist && line.trim_start().starts_with('|')
        })
        .collect()
}

/// A section's rows counted: the total, then one count per status, in
/// [`STATUSES`] order.
fn counts(rows: &[Row]) -> Vec<usize> {
    let mut out = vec![rows.len()];
    out.extend(
        STATUSES
            .iter()
            .map(|s| rows.iter().filter(|r| r.status == *s).count()),
    );
    out
}

/// The spans between backticks.
fn code_spans(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// Whether a code span names a file or directory in the tree.
fn is_path(span: &str) -> bool {
    let path = span.split("::").next().unwrap_or(span);
    path.contains('/')
        && !path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./-".contains(c))
        && [".rs", ".md", ".toml", ".rhype", "/"]
            .iter()
            .any(|end| path.ends_with(end))
}

fn resolve(path: &str) -> PathBuf {
    let root = repo_root();
    if ["crates/", "docs/", "admin-web/"]
        .iter()
        .any(|p| path.starts_with(p))
    {
        root.join(path)
    } else {
        root.join("crates/re-ofscp-server").join(path)
    }
}

/// Every problem with one cited path (`file`, `dir/` or `file.rs::test_fn`).
fn check_path(span: &str, row: &str, problems: &mut Vec<String>) {
    let (path, function) = match span.split_once("::") {
        Some((p, f)) => (p, Some(f)),
        None => (span, None),
    };
    let full = resolve(path);
    let exists = if path.ends_with('/') {
        full.is_dir()
    } else {
        full.is_file()
    };
    if !exists {
        problems.push(format!("{row}: `{span}` does not exist"));
        return;
    }
    if let Some(f) = function {
        let text = read(&full);
        if !text.contains(&format!("fn {f}(")) && !text.contains(&format!("fn {f}<")) {
            problems.push(format!("{row}: no `fn {f}` in `{path}`"));
        }
    }
}

/// The numbers after each "decision"/"decisions" in the evidence.
fn decisions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices("decision") {
        let rest = text[i + "decision".len()..].trim_start_matches('s');
        let mut tail = rest;
        while let Some(after) = tail.strip_prefix(' ').or_else(|| tail.strip_prefix(", ")) {
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if digits.len() != 4 {
                break;
            }
            out.push(digits.clone());
            tail = &after[4..];
        }
    }
    out
}

fn decision_exists(number: &str) -> bool {
    let dir = repo_root().join("docs/decisions");
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{number}-"))
        })
}

#[test]
fn conformance_md_maps_every_checklist_item_to_existing_evidence() {
    let spec = spec_checklist(&read(&common::spec_dir().join("docs/ofscp_spec.md")));
    let doc_text = read(&repo_root().join("CONFORMANCE.md"));
    let doc = doc_checklist(&doc_text);
    let mut problems = Vec::new();
    if let Some(line) = tables_outside_checklist(&doc_text).first() {
        problems.push(format!(
            "a table outside Checklist: counts are not stored in the file (print them with `print_summary`), found: {line}"
        ));
    }

    let spec_headings: Vec<&str> = spec.iter().map(|(h, _)| h.as_str()).collect();
    let doc_headings: Vec<&str> = doc.iter().map(|(h, _)| h.as_str()).collect();
    assert_eq!(
        doc_headings, spec_headings,
        "the checklist's subsections, in spec order"
    );
    assert_eq!(
        spec.len(),
        PREFIXES.len(),
        "a row-ID prefix for each §12 subsection"
    );

    for (((heading, items), (_, rows)), prefix) in spec.iter().zip(&doc).zip(PREFIXES) {
        if rows.len() != items.len() {
            problems.push(format!(
                "{heading}: {} rows for {} items",
                rows.len(),
                items.len()
            ));
        }
        for (n, (row, item)) in rows.iter().zip(items).enumerate() {
            let id = format!("{prefix}{}", n + 1);
            if row.id != id {
                problems.push(format!(
                    "{heading}: row {} is `{}`, expected `{id}`",
                    n + 1,
                    row.id
                ));
            }
            let matches = match row.item.strip_suffix('…') {
                Some(opening) => item.starts_with(opening),
                None => *item == row.item,
            };
            if !matches || row.item.trim_end_matches('…').trim().is_empty() {
                problems.push(format!(
                    "{id}: item text no longer opens the spec's: {item}"
                ));
            }
            let hash = item_hash(item);
            if row.hash != hash {
                problems.push(format!(
                    "{id}: the spec's item changed; re-check the row against it, then set its hash to `{hash}`. Now: {item}"
                ));
            }
            if row.status == "Done" && row.evidence.contains("session `") {
                problems.push(format!(
                    "{id}: Done, but its evidence names a session with work left"
                ));
            }
            if !STATUSES.contains(&row.status.as_str()) {
                problems.push(format!("{id}: unknown status `{}`", row.status));
            }
            if row.evidence.trim().is_empty() {
                problems.push(format!("{id}: no evidence"));
            }
            for span in code_spans(&row.evidence).into_iter().filter(|s| is_path(s)) {
                check_path(span, &id, &mut problems);
            }
            for number in decisions(&row.evidence) {
                if !decision_exists(&number) {
                    problems.push(format!("{id}: no docs/decisions/{number}-*.md"));
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "CONFORMANCE.md is out of date:\n{}",
        problems.join("\n")
    );
}

/// Prints the counts per section and status, computed from the rows, as
/// the Markdown table a PR or report can quote:
/// `cargo test -p re-ofscp-server --test conformance_doc -- --exact print_summary --nocapture`.
/// It reads only `CONFORMANCE.md`, so it needs no spec checkout.
#[test]
fn print_summary() {
    let doc = doc_checklist(&read(&repo_root().join("CONFORMANCE.md")));
    assert!(!doc.is_empty(), "CONFORMANCE.md has a checklist");
    println!("| Section | Items | {} |", STATUSES.join(" | "));
    println!("|---|---|{}", "---|".repeat(STATUSES.len()));
    for (heading, rows) in &doc {
        let c = counts(rows);
        let cells: Vec<String> = c.iter().map(usize::to_string).collect();
        println!("| {heading} | {} |", cells.join(" | "));
    }
}

#[test]
fn a_table_outside_the_checklist_is_found() {
    let doc = "## Summary\n\nPrinted, not stored.\n\n| Section | Items |\n|---|---|\n\n## Checklist\n\n### Provider MUST\n\n| ID | Item |\n|---|---|\n\n## Notes\n\n|x|\n";
    assert_eq!(
        tables_outside_checklist(doc),
        ["| Section | Items |", "|---|---|", "|x|"]
    );
    let clean =
        "## Summary\n\nPrinted, not stored.\n\n## Checklist\n\n### Provider MUST\n\n| ID |\n";
    assert!(tables_outside_checklist(clean).is_empty());
}

#[test]
fn counts_follow_the_statuses() {
    let row = |status: &str| Row {
        id: String::new(),
        item: String::new(),
        status: status.to_owned(),
        evidence: String::new(),
        hash: String::new(),
    };
    let rows = [row("Done"), row("Done"), row("In progress"), row("N/A")];
    assert_eq!(counts(&rows), [4, 2, 1, 0, 0, 1]);
}

#[test]
fn decisions_and_paths_are_read_from_the_evidence() {
    assert_eq!(decisions("decision 0004"), ["0004"]);
    assert_eq!(
        decisions("x (decisions 0023, 0024); decision 0019 \"Guests\""),
        ["0023", "0024", "0019"]
    );
    assert!(decisions("decision record").is_empty());
    assert!(is_path("src/replay/"));
    assert!(is_path(
        "tests/remote_keys.rs::an_unusable_entry_is_ignored_and_the_rest_are_used"
    ));
    assert!(is_path("crates/ofscp-core/src/dm.rs"));
    assert!(!is_path("/api/auth/device-keys"));
    assert!(!is_path("private, no-cache"));
    assert!(!is_path("post:<type>"));
}
