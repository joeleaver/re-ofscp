//! The bounds on JSON texts this provider did not write itself: every
//! request body and WebSocket frame, and every fetched document
//! (docs/decisions/0025).
//!
//! What a client sends may be stored as JSON text, read back, and sent on
//! inside another document. Within these bounds it survives all of that:
//!
//! - It nests at most [`MAX_DEPTH`] arrays and objects. JSON parsers limit
//!   depth (serde_json's limit is 128), and every envelope adds to it.
//! - No member, at any depth, has a name in [`RESERVED_NAMES`], which
//!   serde_json gives a meaning of its own.
//!
//! Decode such a text with [`from_slice`], [`Bounded`] or
//! [`Object`](crate::object_body::Object), never with `serde_json` alone.

use serde::de::{DeserializeOwned, Error};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

/// The most arrays and objects a client's text may nest, itself included
/// (provider policy).
pub const MAX_DEPTH: usize = 64;

/// The same bound on a JSON column read back: wider, so that what was stored
/// before [`MAX_DEPTH`] applied stays readable, but still leaving room for
/// the envelopes it is sent in below the common limit of 128.
pub const MAX_STORED_DEPTH: usize = 120;

/// The member names serde_json uses for itself, under some of its features.
/// Any crate of the build may turn those on for all of them.
pub const RESERVED_NAMES: [&str; 2] = [
    "$serde_json::private::RawValue",
    "$serde_json::private::Number",
];

/// Why a text is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// It is too deep.
    #[error("the JSON is nested too deeply")]
    TooDeep,
    /// It has a member with one of [`RESERVED_NAMES`].
    #[error("the JSON has a member with a reserved name")]
    ReservedName,
}

/// Whether `raw` is within the bounds, with at most `max_depth` levels. A
/// [`RawValue`] is syntactically valid JSON, which is all this relies on;
/// it is read as text, so nothing in it is interpreted or refused for
/// anything else (its numbers, say, or unpaired surrogates).
pub fn check(raw: &RawValue, max_depth: usize) -> Result<(), Refused> {
    let text = raw.get();
    let bytes = text.as_bytes();
    let mut depth = 0_usize;
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Err(Refused::TooDeep);
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b'"' => {
                let end = string_end(bytes, at);
                // A string with a colon after it is a member's name.
                let next = bytes[end..].iter().find(|b| !b.is_ascii_whitespace());
                if next == Some(&b':') && is_reserved(&text[at..end]) {
                    return Err(Refused::ReservedName);
                }
                at = end;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    Ok(())
}

/// The index just past the string literal that starts at `start`.
fn string_end(bytes: &[u8], start: usize) -> usize {
    let mut at = start + 1;
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'"' => return at + 1,
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    bytes.len()
}

/// Whether a string literal spells one of the [`RESERVED_NAMES`].
fn is_reserved(literal: &str) -> bool {
    // One that is no Unicode string is none of them.
    serde_json::from_str::<String>(literal).is_ok_and(|s| RESERVED_NAMES.contains(&s.as_str()))
}

/// The text of the value `d` is at, if it is within the bounds. `d` must be
/// a `serde_json` text deserializer.
pub(crate) fn bounded<'de, D: Deserializer<'de>>(d: D) -> Result<Box<RawValue>, D::Error> {
    // Checks the syntax and the encoding of the whole text, without
    // recursion, and interprets none of it.
    let raw = Box::<RawValue>::deserialize(d)?;
    check(&raw, MAX_DEPTH).map_err(D::Error::custom)?;
    Ok(raw)
}

/// Any JSON value within the bounds, read as a `T`: `Json<Bounded<T>>`. Like
/// [`Object`](crate::object_body::Object), it can only be read by a
/// `serde_json` text deserializer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bounded<T>(pub T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for Bounded<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = bounded(d)?;
        serde_json::from_str(raw.get())
            .map(Self)
            .map_err(D::Error::custom)
    }
}

/// A `T` from a JSON text within the bounds.
pub fn from_slice<T: DeserializeOwned>(body: &[u8]) -> serde_json::Result<T> {
    serde_json::from_slice(body).map(|Bounded(value)| value)
}

#[cfg(test)]
#[path = "json_text_tests.rs"]
mod tests;
