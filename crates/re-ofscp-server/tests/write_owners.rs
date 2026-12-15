//! Who may write what (docs/decisions/0020, "One writer each"): nothing
//! outside `groups/row_write.rs` writes a `Membership` row, except ending a
//! deleted group's memberships (`groups/ending.rs`) and purging them
//! (`groups/store.rs`); nothing outside `groups/owner_store.rs` writes a
//! group's `owner`, except creating the group (`groups/store_group_writes.rs`). Every
//! such write must speak row versions or the group's revision, so one
//! written anywhere else would break the transfer protocol's invariants.
//!
//! Read from the source: every query is built with `Ql::new("…")` and
//! `.raw("…")` (CLAUDE.md, "Data layer"). Each Rust statement that builds
//! one is judged on its string literals: by its table when it names one
//! (`Ql::new("Membership…")`), and otherwise (a chain on a helper's query,
//! such as `row_write.rs`'s) by the tables its file queries.

use std::path::{Path, PathBuf};

/// One Rust statement that builds a query: its file (relative to
/// `src/`), the table it names if it starts one, and its string literals,
/// joined.
struct Statement {
    file: String,
    table: Option<String>,
    text: String,
}

impl Statement {
    /// Whether it writes something.
    fn writes(&self) -> bool {
        self.text.contains(".update(")
            || self.text.contains(".update_one(")
            || self.text.contains(".delete()")
            || self.text.contains(".create(")
    }

    /// Whether it writes a `Membership` row: named, or (unnamed) in a
    /// file that queries that table.
    fn writes_membership(&self, files: &Tables) -> bool {
        self.writes() && self.on("Membership", files)
    }

    /// Whether it writes a group's `owner` field.
    fn writes_owner(&self, files: &Tables) -> bool {
        (self.text.contains("{ owner: ") || self.text.contains(", owner: "))
            && self.on("Group", files)
    }

    fn on(&self, table: &str, files: &Tables) -> bool {
        match &self.table {
            Some(t) => t == table,
            None => files.queries(&self.file, table),
        }
    }
}

/// The tables each file names in a `Ql::new`.
struct Tables(Vec<(String, String)>);

impl Tables {
    fn queries(&self, file: &str, table: &str) -> bool {
        self.0.iter().any(|(f, t)| f == file && t == table)
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The contents of the string literals in `code`, in order and joined.
/// Escapes are kept as written: only `\"` matters here, so as not to end
/// a literal early.
fn literals(code: &str) -> String {
    let mut out = String::new();
    let mut chars = code.chars();
    let mut inside = false;
    while let Some(c) = chars.next() {
        match (inside, c) {
            (false, '"') => inside = true,
            (true, '"') => inside = false,
            (true, '\\') => {
                out.push(c);
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            (true, _) => out.push(c),
            (false, _) => {}
        }
    }
    out
}

/// `code` without its comment lines (whose quotes would confuse
/// [`literals`]).
fn without_comments(code: &str) -> String {
    code.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `code` cut into statements: at each `;`, and at the end of each item or
/// method (a closing brace alone on its line, at most one level in), as
/// one may end on an expression with no `;`.
fn statements_of(code: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (at, c) in code.char_indices() {
        let ends_item = c == '\n'
            && code[start..at]
                .rsplit('\n')
                .next()
                .is_some_and(|line| line == "}" || line == "    }");
        if c == ';' || ends_item {
            out.push(&code[start..at]);
            start = at + 1;
        }
    }
    out.push(&code[start..]);
    out
}

/// Where a statement that builds on a query it did not start (a chain on a
/// helper's `Ql`) begins: the line of its first `.raw("`.
fn chain_start(statement: &str) -> Option<usize> {
    let raw = statement.find(".raw(\"")?;
    Some(statement[..raw].rfind('\n').map_or(0, |nl| nl + 1))
}

/// Every statement building a query in the crate's sources, and the
/// tables each file names.
fn statements() -> (Vec<Statement>, Tables) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let (mut found, mut tables) = (Vec::new(), Vec::new());
    for path in files {
        let code = without_comments(&std::fs::read_to_string(&path).unwrap());
        let file = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for statement in statements_of(&code) {
            // `Ql::update_one("T", filter, set)` names its table as an
            // argument (docs/decisions/0040); judge it as `T.update_one(…)`.
            if let Some(at) = statement.find("Ql::update_one(\"") {
                let statement = &statement[at + "Ql::update_one(\"".len()..];
                let table = &statement[..statement.find('"').unwrap_or(0)];
                tables.push((file.clone(), table.to_owned()));
                found.push(Statement {
                    file: file.clone(),
                    table: Some(table.to_owned()),
                    text: format!("{table}.update_one({})", literals(statement)),
                });
                continue;
            }
            let named = statement.find("Ql::new(\"");
            let Some(start) = named.or_else(|| chain_start(statement)) else {
                continue;
            };
            let statement = &statement[start..];
            // A query starts with its table; a fragment (an `update_one`
            // filter or set, `", owner: "`) names none, and is judged by
            // its file's tables as a chain is.
            let table = named.and_then(|_| {
                let named = &statement["Ql::new(\"".len()..];
                let end = named.find(['.', '"', '(']).unwrap_or(named.len());
                let table = &named[..end];
                table
                    .starts_with(|c: char| c.is_ascii_uppercase())
                    .then(|| table.to_owned())
            });
            if let Some(t) = &table {
                tables.push((file.clone(), t.clone()));
            }
            found.push(Statement {
                file: file.clone(),
                table,
                text: literals(statement),
            });
        }
    }
    (found, Tables(tables))
}

#[test]
fn only_row_write_writes_memberships() {
    let (all, tables) = statements();
    let writes = |s: &&Statement| s.writes_membership(&tables);
    assert!(
        all.iter()
            .filter(writes)
            .any(|s| s.file == "groups/row_write.rs" && s.table.is_none()),
        "the finder finds row_write.rs's writes on its helper's query"
    );
    let others: Vec<_> = all
        .iter()
        .filter(writes)
        .filter(|s| s.file != "groups/row_write.rs")
        .map(|s| (s.file.as_str(), s.text.as_str()))
        .collect();
    let exempt = |(file, text): &(&str, &str)| match *file {
        // Ending a deleted group's active memberships.
        "groups/ending.rs" => {
            text.starts_with("Membership.filter(.group_id == ")
                && text.ends_with(").update({ status:  })")
        }
        // The purge of a deleted group's rows.
        "groups/store.rs" => *text == "Membership.filter(.group_id == ).delete()",
        _ => false,
    };
    let stray: Vec<_> = others.iter().filter(|w| !exempt(w)).collect();
    assert!(
        stray.is_empty(),
        "Membership written outside row_write.rs: {stray:#?}"
    );
    assert_eq!(others.len(), 2, "the exempt writes, once each: {others:#?}");
}

#[test]
fn only_owner_store_writes_owners() {
    let (all, tables) = statements();
    let writes = |s: &&Statement| s.writes_owner(&tables);
    assert!(
        all.iter()
            .filter(writes)
            .any(|s| s.file == "groups/owner_store.rs" && s.table.is_none()),
        "the finder finds owner_store.rs's commit"
    );
    let others: Vec<_> = all
        .iter()
        .filter(writes)
        .filter(|s| s.file != "groups/owner_store.rs")
        .map(|s| (s.file.as_str(), s.text.as_str()))
        .collect();
    let stray: Vec<_> = others
        .iter()
        .filter(|(file, text)| {
            !(*file == "groups/store_group_writes.rs" && text.starts_with("Group.create("))
        })
        .collect();
    assert!(
        stray.is_empty(),
        "owner written outside owner_store.rs: {stray:#?}"
    );
    assert_eq!(others.len(), 1, "creating a group, once: {others:#?}");
}

#[test]
fn the_finder_reads_literals_and_escapes() {
    assert_eq!(
        literals(r#"Ql::new("Membership.filter(.key == ").str(k).raw(").delete()")"#),
        "Membership.filter(.key == ).delete()"
    );
    assert_eq!(literals(r#"x("a\"b") + "c""#), r#"a\"bc"#);
}
