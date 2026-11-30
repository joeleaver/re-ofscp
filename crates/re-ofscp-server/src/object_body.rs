//! Request bodies that must be JSON objects, as every request schema says.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// A `T` read from an object and nothing else: a derived struct would also
/// read an array, field by field. Use it wherever a route decodes a struct
/// straight from its body, as in `Json(Object(req)): Json<Object<T>>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        /// Accepts a map; the trait's defaults refuse everything else.
        struct MapOnly<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOnly<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        d.deserialize_map(MapOnly(PhantomData))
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
        assert_eq!(
            read(r#"{"a": 1, "x": 2}"#).unwrap().0,
            Body { a: 1, b: None }
        );
        // Serde alone would read this one.
        assert!(serde_json::from_str::<Body>(r#"[1, "x"]"#).is_ok());
        for bad in [r#"[1, "x"]"#, "[1]", "[]", "null", "1", r#"{"a": null}"#] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}
