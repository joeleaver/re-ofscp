//! Client JSON read back from the database (docs/decisions/0025).

use std::ops::Deref;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

use crate::json_text::{self, MAX_STORED_DEPTH};

/// A list of client JSON kept in a document, such as its metadata. A stored
/// list that cannot be read does not fail the document it is in: it reads as
/// empty, and is written back as it stands, so it is lost only when a client
/// replaces it. A document that holds one must be read from JSON text.
#[derive(Debug, Clone)]
pub struct StoredList<T>(Content<T>);

#[derive(Debug, Clone)]
enum Content<T> {
    Read(Vec<T>),
    Unreadable(Box<RawValue>),
}

impl<T> StoredList<T> {
    /// Whether what is stored could not be read.
    pub fn is_unreadable(&self) -> bool {
        matches!(self.0, Content::Unreadable(_))
    }

    /// Whether nothing is stored.
    pub fn is_absent(&self) -> bool {
        !self.is_unreadable() && self.is_empty()
    }
}

impl<T> Default for StoredList<T> {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl<T> From<Vec<T>> for StoredList<T> {
    fn from(list: Vec<T>) -> Self {
        Self(Content::Read(list))
    }
}

impl<T> Deref for StoredList<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        match &self.0 {
            Content::Read(list) => list,
            Content::Unreadable(_) => &[],
        }
    }
}

impl<T: PartialEq> PartialEq for StoredList<T> {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Content::Read(a), Content::Read(b)) => a == b,
            (Content::Unreadable(a), Content::Unreadable(b)) => a.get() == b.get(),
            _ => false,
        }
    }
}

impl<T: Serialize> Serialize for StoredList<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Content::Read(list) => list.serialize(s),
            Content::Unreadable(raw) => raw.serialize(s),
        }
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for StoredList<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(d)?;
        Ok(match read_list(&raw) {
            Some(list) => list.into(),
            None => Self(Content::Unreadable(raw)),
        })
    }
}

fn read_list<T: DeserializeOwned>(raw: &RawValue) -> Option<Vec<T>> {
    json_text::check(raw, MAX_STORED_DEPTH).ok()?;
    serde_json::from_str(raw.get()).ok()
}

/// The list in a column of its own; `None` if it cannot be read. Reading it
/// as empty loses nothing by itself: such a column is written only by a
/// request that sets the list.
pub fn list_column<T: DeserializeOwned>(text: &str) -> Option<Vec<T>> {
    read_list(serde_json::from_str::<&RawValue>(text).ok()?)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::json_text::RESERVED_NAMES;

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Doc {
        name: String,
        #[serde(default, skip_serializing_if = "StoredList::is_absent")]
        list: StoredList<Value>,
    }

    fn nested(n: usize) -> String {
        format!("{}{}", "[".repeat(n), "]".repeat(n))
    }

    fn unreadable() -> [String; 4] {
        [
            nested(MAX_STORED_DEPTH + 1),
            nested(5_000),
            format!(r#"[{{"a":1,"{}":"1"}}]"#, RESERVED_NAMES[0]),
            r#"{"not":"a list"}"#.to_owned(),
        ]
    }

    #[test]
    fn a_readable_list_is_itself() {
        let text = r#"{"name":"n","list":[1,{"a":[2]}]}"#;
        let doc: Doc = serde_json::from_str(text).unwrap();
        assert_eq!(doc.list.to_vec(), [json!(1), json!({"a": [2]})]);
        assert!(!doc.list.is_unreadable() && !doc.list.is_absent());
        assert_eq!(serde_json::to_string(&doc).unwrap(), text);
        let empty = r#"{"name":"n"}"#;
        let doc: Doc = serde_json::from_str(empty).unwrap();
        assert!(doc.list.is_absent());
        assert_eq!(serde_json::to_string(&doc).unwrap(), empty);
    }

    #[test]
    fn an_unreadable_list_reads_as_empty_and_is_kept() {
        for list in unreadable() {
            let text = format!(r#"{{"name":"n","list":{list}}}"#);
            let doc: Doc = serde_json::from_str(&text).unwrap();
            assert_eq!(doc.name, "n");
            assert!(doc.list.is_unreadable() && !doc.list.is_absent());
            assert!(doc.list.is_empty());
            assert_eq!(serde_json::to_string(&doc).unwrap(), text);
            assert_eq!(doc, serde_json::from_str(&text).unwrap());
            assert_ne!(doc.list, StoredList::default());
        }
    }

    #[test]
    fn a_column_that_is_no_readable_list_is_none() {
        assert_eq!(list_column::<Value>("[1]"), Some(vec![json!(1)]));
        for text in unreadable().iter().map(String::as_str).chain(["", "["]) {
            assert_eq!(list_column::<Value>(text), None, "{text:.40}");
        }
    }

    /// What was stored before the bound on clients applied stays readable.
    #[test]
    fn the_stored_bound_is_the_wider_one() {
        const { assert!(json_text::MAX_DEPTH < MAX_STORED_DEPTH) };
        assert!(list_column::<Value>(&nested(MAX_STORED_DEPTH)).is_some());
        assert!(list_column::<Value>(&nested(MAX_STORED_DEPTH + 1)).is_none());
    }
}
