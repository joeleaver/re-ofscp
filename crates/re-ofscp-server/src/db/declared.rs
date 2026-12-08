//! Holding writes to their actor declarations (docs/decisions/0032,
//! *Writes that land late*).
//!
//! A write that stores a guest's actor or handle must declare it
//! ([`super::Ql::actor`], [`super::Ql::names`]), or the fence never sees a
//! write that lands after the guest was upgraded. Nothing in the type of a
//! query says which of its literals are stored, so builds with debug
//! assertions (every test run) check each write to a table the upgrade
//! re-keys before it is sent: a guest named in what it writes, rather than
//! in what it filters on, must be declared ([`undeclared`]). A write that
//! forgets fails every test that makes it.

use crate::accounts::GUEST_PREFIX;

/// The guests (canonical actors or local handles) that `text`, a query to
/// a table in `covered`, stores without declaring them in `declared`.
/// Empty for a read, and for a table the upgrade does not re-key.
///
/// What a write stores is every string literal outside its `filter(…)`
/// clauses, a JSON document inside one included; a guest is a token that
/// starts with [`GUEST_PREFIX`]. A guest is declared if `declared` names
/// its handle, as an actor or a handle.
pub fn undeclared(text: &str, declared: &[String], covered: &[&str]) -> Vec<String> {
    let table = text.split(['.', '(']).next().unwrap_or("");
    if !covered.contains(&table) || !(text.contains(".create(") || text.contains(".update(")) {
        return Vec::new();
    }
    let handle = |a: &str| a.split_once('@').map_or(a, |(h, _)| h).to_owned();
    let declared: Vec<String> = declared.iter().map(|d| handle(d)).collect();
    let mut out = Vec::new();
    for literal in stored_literals(text) {
        for token in guest_tokens(&literal) {
            if !declared.contains(&handle(&token)) && !out.contains(&token) {
                out.push(token);
            }
        }
    }
    out
}

/// The string literals of `text` outside its `filter(…)` clauses, as
/// written (escapes kept: a guest token never holds one).
fn stored_literals(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.char_indices();
    // Open parentheses of the `filter(` clause being skipped; 0 outside.
    let mut filter_depth = 0usize;
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => {
                let mut literal = String::new();
                while let Some((_, c)) = chars.next() {
                    match c {
                        '\\' => {
                            literal.push(c);
                            if let Some((_, e)) = chars.next() {
                                literal.push(e);
                            }
                        }
                        '"' => break,
                        c => literal.push(c),
                    }
                }
                if filter_depth == 0 {
                    out.push(literal);
                }
            }
            '(' if filter_depth > 0 => filter_depth += 1,
            '(' if text[..i].ends_with("filter") => filter_depth = 1,
            ')' if filter_depth > 0 => filter_depth -= 1,
            _ => {}
        }
    }
    out
}

/// Whether `c` may be part of an actor or handle token.
fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':' | '@')
}

/// Every token in `literal` that starts with [`GUEST_PREFIX`], at the
/// start of a token.
fn guest_tokens(literal: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in literal.match_indices(GUEST_PREFIX) {
        if literal[..i].chars().next_back().is_some_and(token_char) {
            continue;
        }
        let token: String = literal[i..]
            .chars()
            .take_while(|c| token_char(*c))
            .collect();
        out.push(token.trim_end_matches(['.', ':']).to_owned());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const COVERED: &[&str] = &["Block", "Message"];

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_stored_guest_must_be_declared() {
        let q = r#"Block.create({ owner: "guest_ab@p.example", blocked: "bob@p.example" })"#;
        assert_eq!(undeclared(q, &[], COVERED), ["guest_ab@p.example"]);
        assert!(undeclared(q, &names(&["guest_ab@p.example"]), COVERED).is_empty());
        // Declared by handle, or as an actor, either way.
        assert!(undeclared(q, &names(&["guest_ab"]), COVERED).is_empty());
    }

    #[test]
    fn a_guest_inside_a_stored_json_document_counts() {
        let q = r#"Message.create({ doc: "{\"to\":[\"guest_cd@p.example\"]}" })"#;
        assert_eq!(undeclared(q, &[], COVERED), ["guest_cd@p.example"]);
    }

    #[test]
    fn filters_reads_and_other_tables_are_not_held() {
        let filtered = r#"Block.filter(.owner == "guest_ab@p.example" && (.k == "guest_x")).update({ rev: "r2" })"#;
        assert!(undeclared(filtered, &[], COVERED).is_empty());
        let deleted = r#"Block.filter(.owner == "guest_ab@p.example").delete()"#;
        assert!(undeclared(deleted, &[], COVERED).is_empty());
        let read = r#"Block.filter(.owner == "guest_ab@p.example").limit(5)"#;
        assert!(undeclared(read, &[], COVERED).is_empty());
        let other = r#"GuestUpgrade.create({ guest: "guest_ab" })"#;
        assert!(undeclared(other, &[], COVERED).is_empty());
        // After a filter, what an update sets is stored.
        let set = r#"Block.filter(.key == "k").update({ owner: "guest_ef" })"#;
        assert_eq!(undeclared(set, &[], COVERED), ["guest_ef"]);
    }

    #[test]
    fn a_guest_token_starts_a_token() {
        let q = r#"Message.create({ a: "xguest_ab", b: "id_guest_cd", c: "hi guest_ef." })"#;
        assert_eq!(undeclared(q, &[], COVERED), ["guest_ef"]);
    }
}
