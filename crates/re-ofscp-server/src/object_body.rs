//! JSON read from bytes that must be one JSON object, as every request
//! schema says.

use serde::de::{DeserializeOwned, Error};
use serde::{Deserialize, Deserializer};

use crate::json_text;

/// A `T` read from a JSON object and nothing else. Use it wherever a struct
/// is decoded from bytes, as in `Json(Object(req)): Json<Object<T>>` or
/// `from_slice::<Object<T>>`. It can only be read by a `serde_json` text
/// deserializer (`from_slice`, `from_str`, axum's `Json`), not `from_value`.
///
/// It closes two gaps of decoding the struct directly: a derived struct also
/// reads an array, field by field; and `from_slice` does not check that the
/// members the struct ignores are UTF-8. The syntax and the encoding of the
/// whole text are checked first, and its bounds ([`json_text`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object<T>(pub T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = json_text::bounded(d)?;
        // The raw text carries no surrounding white space.
        if !text.get().starts_with('{') {
            return Err(D::Error::custom("expected a JSON object"));
        }
        // Located here: whoever reads the `Object` sees it as one value, and
        // cannot say which member the error is about.
        let mut inner = serde_json::Deserializer::from_str(text.get());
        serde_path_to_error::deserialize(&mut inner)
            .map(Self)
            .map_err(|e| {
                if e.path().iter().next().is_none() {
                    D::Error::custom(e.inner())
                } else {
                    D::Error::custom(&e)
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Deserialize)]
    struct Body {
        a: u8,
        #[serde(default)]
        b: Option<String>,
    }

    #[test]
    fn only_an_object_is_read() {
        let read = |s: &str| serde_json::from_str::<Object<Body>>(s);
        for ok in [r#"{"a": 1, "x": 2}"#, " \n{\"a\": 1} "] {
            assert_eq!(read(ok).unwrap().0, Body { a: 1, b: None });
        }
        // Serde alone would read this one.
        assert!(serde_json::from_str::<Body>(r#"[1, "x"]"#).is_ok());
        for bad in [
            r#"[1, "x"]"#,
            "[1]",
            "[]",
            "null",
            "1",
            r#"{"a": null}"#,
            r#"{"a": 1} {}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_text_is_bounded() {
        let read = |x: &str| {
            let text = format!(r#"{{"a": 1, "x": {x}}}"#);
            serde_json::from_str::<Object<Body>>(&text)
        };
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(read(&nested(json_text::MAX_DEPTH - 1)).is_ok());
        assert!(read(&nested(json_text::MAX_DEPTH)).is_err());
        for name in json_text::RESERVED_NAMES {
            assert!(read(&format!(r#"{{"{name}": "1"}}"#)).is_err());
        }
    }

    #[test]
    fn an_error_names_the_member_it_is_about() {
        #[derive(Debug, Deserialize)]
        struct Outer {
            #[allow(dead_code)]
            list: Vec<Body>,
        }
        let e = serde_json::from_str::<Object<Outer>>(r#"{"list": [{"a": 1}, {"a": "x"}]}"#);
        let e = e.unwrap_err().to_string();
        assert!(e.starts_with("list[1].a: invalid type: string"), "{e}");
        // An error about the object as a whole has no path to give.
        let e = serde_json::from_str::<Object<Body>>("{}").unwrap_err();
        assert!(e.to_string().starts_with("missing field `a`"), "{e}");
    }

    #[test]
    fn ignored_members_must_be_utf8() {
        let bad = b"{\"a\": 1, \"x\": \"\xff\"}";
        // Serde alone would read it.
        assert!(serde_json::from_slice::<Body>(bad).is_ok());
        assert!(serde_json::from_slice::<Object<Body>>(bad).is_err());
        // Whatever the grammar allows is still ignored.
        for x in ["1e999", r#""\ud800""#] {
            let ok = format!(r#"{{"a": 1, "x": {x}}}"#);
            assert!(serde_json::from_slice::<Object<Body>>(ok.as_bytes()).is_ok());
        }
    }
}
