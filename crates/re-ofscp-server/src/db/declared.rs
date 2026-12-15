//! Holding writes to their actor declarations (docs/decisions/0040,
//! *Which writes are guarded*).
//!
//! A write that stores a guest's actor or handle must declare it
//! ([`super::Ql::actor`], [`super::Ql::names`]), or it is not guarded, and
//! can land under the guest's name after its upgrade re-keyed it
//! ([`super::guest_guard`]). And a write must declare *only* what it
//! stores: a declaration guards the write, and a needless guard refuses it
//! while the guest is being re-keyed. Nothing in the type of a query says
//! which of its literals are stored, so builds with debug assertions
//! (every test run) check each write before it is sent ([`check`]): the
//! guests held by fields that the schema says hold actors
//! ([`ActorField`], listed per table by [`crate::upgrade::actor_fields`])
//! must be exactly those declared, by handle. A write that forgets one, or
//! declares one it does not store, fails every test that makes it.
//!
//! The check goes by field, not by text: what a user wrote (a message body,
//! a display name, a reaction's name) is never in an actor field, so "hi
//! guest_bob" stores no guest, whatever it says.

use crate::accounts::GUEST_PREFIX;

/// A field of a table that holds actors or local handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorField {
    /// The type, as named in `schema.rhype`.
    pub table: &'static str,
    /// The field, as named in `schema.rhype`.
    pub field: &'static str,
    /// Where in the field's value the actors are.
    pub holds: Holds,
}

/// Where in a field's value its actors are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    /// The whole value is one actor or local handle.
    Whole,
    /// The value is a key of words joined by single spaces, and the words
    /// at these positions (from 0) are actors.
    Words(&'static [usize]),
    /// The value is a JSON list of actors.
    List,
}

impl Holds {
    /// The actors `value` holds.
    fn actors(self, value: &str) -> Vec<String> {
        match self {
            Self::Whole => vec![value.to_owned()],
            Self::Words(at) => {
                let words: Vec<&str> = value.split(' ').collect();
                at.iter()
                    .filter_map(|i| words.get(*i))
                    .map(|w| (*w).to_owned())
                    .collect()
            }
            // A list that is not one is taken whole, so that a guest
            // written as a bare value is still held to its declaration.
            Self::List => serde_json::from_str(value).unwrap_or_else(|_| vec![value.to_owned()]),
        }
    }
}

/// Panic if `q` stores a guest in a field of `fields` without declaring it
/// ([`undeclared`]), or declares a guest that no field of `fields` it
/// writes stores ([`overdeclared`]).
pub fn check(q: &super::Ql, fields: &[ActorField]) {
    let missing = undeclared(q.as_str(), q.named(), fields);
    assert!(
        missing.is_empty(),
        "a write stores {missing:?} without declaring it (Ql::actor or Ql::names): {}",
        q.as_str()
    );
    let extra = overdeclared(q.as_str(), q.named(), fields);
    assert!(
        extra.is_empty(),
        "a write declares {extra:?} without storing it in an actor field \
         (use Ql::str in a filter, or Ql::guarded_on): {}",
        q.as_str()
    );
}

/// The guests of `declared` that `text`, a query, stores in no field of
/// `fields`, compared by handle. Every declaration of a read, a delete, or
/// a write to a table with no actor fields is one.
pub fn overdeclared(text: &str, declared: &[String], fields: &[ActorField]) -> Vec<String> {
    let stored: Vec<String> = stored_actors(text, fields);
    declared
        .iter()
        .filter(|d| !stored.iter().any(|s| handle(s) == handle(d)))
        .cloned()
        .collect()
}

/// Every actor `text`, a query, stores in a field of `fields`: nothing
/// for a read, a delete, or a write to a table with no actor fields.
fn stored_actors(text: &str, fields: &[ActorField]) -> Vec<String> {
    let table = text.split(['.', '(']).next().unwrap_or("");
    let fields: Vec<&ActorField> = fields.iter().filter(|f| f.table == table).collect();
    if fields.is_empty() || !(text.contains(".create(") || text.contains(".update(")) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for (name, value) in stored_fields(text) {
        for f in fields.iter().filter(|f| f.field == name) {
            for actor in f.holds.actors(&value) {
                if !out.contains(&actor) {
                    out.push(actor);
                }
            }
        }
    }
    out
}

/// The guests (canonical actors or local handles) that `text`, a query,
/// stores in a field of `fields` without declaring them in `declared`.
/// Empty for a read, and for a write to a table with no actor fields.
///
/// What a write stores in a field is a string literal that follows the
/// field's name and a colon, outside the write's `filter(…)` clauses (what
/// a filter compares is not stored). A guest is declared if `declared`
/// names its handle, as an actor or as a handle.
pub fn undeclared(text: &str, declared: &[String], fields: &[ActorField]) -> Vec<String> {
    let declared: Vec<&str> = declared.iter().map(|d| handle(d)).collect();
    stored_actors(text, fields)
        .into_iter()
        .filter(|a| {
            let h = handle(a);
            h.starts_with(GUEST_PREFIX) && !declared.contains(&h)
        })
        .collect()
}

/// The handle of an actor (`handle@domain`), or a handle as it is.
fn handle(actor: &str) -> &str {
    actor.split_once('@').map_or(actor, |(h, _)| h)
}

/// Every `field: "literal"` of `text` outside its `filter(…)` clauses: the
/// field's name, and the literal's value (unescaped).
fn stored_fields(text: &str) -> Vec<(&str, String)> {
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
                            if let Some((_, e)) = chars.next() {
                                literal.push(e);
                            }
                        }
                        '"' => break,
                        c => literal.push(c),
                    }
                }
                if filter_depth == 0
                    && let Some(name) = field_before(&text[..i])
                {
                    out.push((name, literal));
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

/// The field name that `before`, the text up to a literal, ends with as
/// `name:` (spaces allowed around the colon), if it does.
fn field_before(before: &str) -> Option<&str> {
    let before = before.trim_end().strip_suffix(':')?.trim_end();
    let start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let name = &before[start..];
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Ql;

    const FIELDS: &[ActorField] = &[
        ActorField {
            table: "Block",
            field: "owner",
            holds: Holds::Whole,
        },
        ActorField {
            table: "Block",
            field: "key",
            holds: Holds::Words(&[0, 1]),
        },
        ActorField {
            table: "Message",
            field: "author",
            holds: Holds::Whole,
        },
        ActorField {
            table: "PrivacySettings",
            field: "allow_list",
            holds: Holds::List,
        },
    ];

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_stored_guest_must_be_declared() {
        let q = r#"Block.create({ owner: "guest_ab@p.example", key: "guest_ab@p.example bob@p.example" })"#;
        assert_eq!(undeclared(q, &[], FIELDS), ["guest_ab@p.example"]);
        assert!(undeclared(q, &names(&["guest_ab@p.example"]), FIELDS).is_empty());
        // Declared by handle, or as an actor, either way.
        assert!(undeclared(q, &names(&["guest_ab"]), FIELDS).is_empty());
    }

    #[test]
    fn every_position_and_list_entry_is_held() {
        let key = r#"Block.create({ key: "bob@p.example guest_cd@p.example" })"#;
        assert_eq!(undeclared(key, &[], FIELDS), ["guest_cd@p.example"]);
        let list = r#"PrivacySettings.create({ allow_list: "[\"guest_ef@p.example\",\"bob@p.example\"]" })"#;
        assert_eq!(undeclared(list, &[], FIELDS), ["guest_ef@p.example"]);
    }

    #[test]
    fn user_text_is_not_an_actor_field() {
        // A message body, and a key's word that is not an actor's place.
        let q = r#"Message.create({ author: "bob@p.example", doc: "{\"text\":\"hi guest_x\"}" })"#;
        assert!(undeclared(q, &[], FIELDS).is_empty());
        let words = r#"Block.create({ key: "bob@p.example ann@p.example guest_x" })"#;
        assert!(undeclared(words, &[], FIELDS).is_empty());
    }

    #[test]
    fn filters_reads_and_other_tables_are_not_held() {
        let filtered = r#"Block.filter(.owner == "guest_ab@p.example" && (.key == "guest_x")).update({ rev: "r2" })"#;
        assert!(undeclared(filtered, &[], FIELDS).is_empty());
        let deleted = r#"Block.filter(.owner == "guest_ab@p.example").delete()"#;
        assert!(undeclared(deleted, &[], FIELDS).is_empty());
        let read = r#"Block.filter(.owner == "guest_ab@p.example").limit(5)"#;
        assert!(undeclared(read, &[], FIELDS).is_empty());
        let other = r#"GuestUpgrade.create({ guest: "guest_ab" })"#;
        assert!(undeclared(other, &[], FIELDS).is_empty());
        // After a filter, what an update sets is stored.
        let set = r#"Block.filter(.key == "k").update({ owner: "guest_ef" })"#;
        assert_eq!(undeclared(set, &[], FIELDS), ["guest_ef"]);
    }

    #[test]
    fn a_declared_guest_must_be_stored() {
        let stored =
            r#"Block.create({ owner: "bob@p.example", key: "bob@p.example guest_ab@p.example" })"#;
        assert!(overdeclared(stored, &names(&["guest_ab@p.example"]), FIELDS).is_empty());
        // By handle, as an actor or as a handle.
        assert!(overdeclared(stored, &names(&["guest_ab"]), FIELDS).is_empty());
        assert_eq!(
            overdeclared(stored, &names(&["guest_cd@p.example"]), FIELDS),
            ["guest_cd@p.example"]
        );
        // Named only in a filter, deleted, read, or a table with no actor
        // fields: stored nowhere.
        let filtered = r#"Block.filter(.owner == "guest_ab").update({ rev: "r2" })"#;
        assert_eq!(
            overdeclared(filtered, &names(&["guest_ab"]), FIELDS),
            ["guest_ab"]
        );
        let deleted = r#"Block.filter(.owner == "guest_ab").delete()"#;
        assert_eq!(
            overdeclared(deleted, &names(&["guest_ab"]), FIELDS),
            ["guest_ab"]
        );
        let other = r#"GuestUpgrade.create({ guest: "guest_ab" })"#;
        assert_eq!(
            overdeclared(other, &names(&["guest_ab"]), FIELDS),
            ["guest_ab"]
        );
        // In a field that holds no actors (a message body).
        let body = r#"Message.create({ author: "bob@p.example", doc: "guest_ab" })"#;
        assert_eq!(
            overdeclared(body, &names(&["guest_ab"]), FIELDS),
            ["guest_ab"]
        );
    }

    #[test]
    #[should_panic(expected = "without storing it")]
    fn a_guest_declared_in_a_filter_fails_the_check() {
        let q = Ql::new("Block.filter(.owner == ")
            .actor("guest_x@p.example")
            .raw(").update({ rev: ")
            .str("r2")
            .raw(" })");
        check(&q, FIELDS);
    }

    #[test]
    fn an_update_of_one_object_declares_what_it_sets() {
        let q = Ql::update_one(
            "Block",
            Ql::new(".key == ").str("k"),
            Ql::new("owner: ").actor("guest_x@p.example"),
        );
        check(&q, FIELDS);
    }

    #[test]
    fn user_text_with_a_guest_name_passes_the_check() {
        let q = Ql::new("Message.create({ author: ")
            .actor("bob@p.example")
            .raw(", doc: ")
            .str(r#"{"text":"hi guest_x, and guest_bob@p.example"}"#)
            .raw(" })");
        check(&q, FIELDS);
        // Declared, a guest author passes too.
        check(
            &Ql::new("Message.create({ author: ")
                .actor("guest_x@p.example")
                .raw(" })"),
            FIELDS,
        );
    }

    #[test]
    #[should_panic(expected = "without declaring it")]
    fn an_undeclared_actor_field_fails_the_check() {
        let q = Ql::new("Message.create({ author: ")
            .str("guest_x@p.example")
            .raw(", doc: ")
            .str("{}")
            .raw(" })");
        check(&q, FIELDS);
    }

    #[test]
    fn the_schema_fields_hold_a_message_body_apart() {
        let fields = crate::upgrade::actor_fields::all();
        let body = Ql::new("Message.create({ author: ")
            .actor("bob@p.example")
            .raw(", doc: ")
            .str(r#"{"text":"hi guest_x"}"#)
            .raw(" })");
        check(&body, fields);
        let q = Ql::new("Message.create({ author: ")
            .str("guest_x@p.example")
            .raw(" })");
        assert_eq!(
            undeclared(q.as_str(), q.named(), fields),
            ["guest_x@p.example"]
        );
    }
}
