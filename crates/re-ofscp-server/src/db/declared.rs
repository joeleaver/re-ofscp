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

use re_ofscp_types::{Actor, is_valid_handle};
use serde_json::Value;

use crate::accounts::GUEST_PREFIX;

/// The guests (canonical actors or local handles) that `text`, a query to
/// a table in `covered`, stores without declaring them in `declared`.
/// Empty for a read, and for a table the upgrade does not re-key.
///
/// What a write stores is every string literal outside its `filter(…)`
/// clauses. A stored literal names a guest when its whole value is a
/// guest's actor or handle ([`guest_name`]), or, for a literal holding a
/// JSON document, when a string in it is, whole (an object's key
/// included). Free text that merely mentions such a token, such as a
/// message body or a nickname, names nobody: it is not an actor the fence
/// re-keys. A key that embeds an actor (`"{actor} {rest}"`,
/// [`crate::upgrade::rekey::Keyed`]) is always written with the actor's own
/// column, which is checked. A guest is declared if `declared` names its
/// handle, as an actor or a handle.
pub fn undeclared(text: &str, declared: &[String], covered: &[&str]) -> Vec<String> {
    let table = text.split(['.', '(']).next().unwrap_or("");
    if !covered.contains(&table) || !(text.contains(".create(") || text.contains(".update(")) {
        return Vec::new();
    }
    let handle = |a: &str| a.split_once('@').map_or(a, |(h, _)| h).to_owned();
    let declared: Vec<String> = declared.iter().map(|d| handle(d)).collect();
    let mut out = Vec::new();
    for literal in stored_literals(text) {
        for name in guest_names(&unescape(&literal)) {
            if !declared.contains(&handle(&name)) && !out.contains(&name) {
                out.push(name);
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

/// `literal` (as written in a query) with its escapes undone: `Ql::str`
/// escapes only `"` and `\`.
fn unescape(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len());
    let mut chars = literal.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    out
}

/// The guests a stored value names: the value itself if it is one, or
/// every string of the JSON document it holds that is one.
fn guest_names(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    match serde_json::from_str::<Value>(value) {
        Ok(doc @ (Value::Object(_) | Value::Array(_))) => json_guests(&doc, &mut out),
        Ok(Value::String(s)) if guest_name(&s) => out.push(s),
        _ if guest_name(value) => out.push(value.to_owned()),
        _ => {}
    }
    out
}

/// Every string in `doc`, an object's keys included, that names a guest.
fn json_guests(doc: &Value, out: &mut Vec<String>) {
    match doc {
        Value::String(s) if guest_name(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| json_guests(v, out)),
        Value::Object(map) => {
            for (k, v) in map {
                if guest_name(k) {
                    out.push(k.clone());
                }
                json_guests(v, out);
            }
        }
        _ => {}
    }
}

/// Whether `value`, whole, is a guest's canonical actor or local handle.
fn guest_name(value: &str) -> bool {
    if value.contains('@') {
        Actor::parse_canonical(value).is_ok_and(|a| a.handle().starts_with(GUEST_PREFIX))
    } else {
        value.starts_with(GUEST_PREFIX) && is_valid_handle(value)
    }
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
    fn only_a_whole_value_names_a_guest() {
        let q = r#"Message.create({ a: "xguest_ab", b: "id_guest_cd", c: "guest_ef" })"#;
        assert_eq!(undeclared(q, &[], COVERED), ["guest_ef"]);
    }

    #[test]
    fn free_text_mentioning_a_guest_names_nobody() {
        let body =
            r#"Message.create({ text: "ask guest_0123456789abcdef@p.example, or guest_ab" })"#;
        assert!(undeclared(body, &[], COVERED).is_empty());
        let doc = r#"Message.create({ doc: "{\"text\":\"hi guest_ab@p.example\"}" })"#;
        assert!(undeclared(doc, &[], COVERED).is_empty());
        // An object's key that is a guest's actor still counts.
        let keyed = r#"Message.create({ doc: "{\"guest_ab@p.example\":1}" })"#;
        assert_eq!(undeclared(keyed, &[], COVERED), ["guest_ab@p.example"]);
    }
}
