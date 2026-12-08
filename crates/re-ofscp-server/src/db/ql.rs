//! Building rhypedb query-language text safely.
//!
//! rhypedb has no bind parameters: values travel inside the query text. To
//! make injection impossible by construction, a [`Ql`] can only be extended
//! with **static** text (`&'static str`, i.e. written in this source code)
//! or with **typed literals** that this module renders and escapes. A value
//! that came from a request can therefore never become query syntax.
//!
//! String literals use the two escapes rhypedb's parser defines (`\"` and
//! `\\`); every other character, including newlines and control characters,
//! is taken verbatim inside the quotes. `tests/db.rs` round-trips hostile
//! strings through a real server to hold this to account.
//!
//! A write that stores an actor says so with [`Ql::actor`] (or
//! [`Ql::names`]): once the write has been applied, the [`Db`](super::Db)
//! notes the guest actors it named ([`super::named`]), which is how a write
//! that lands after a guest was claimed or merged is re-keyed
//! (docs/decisions/0032, *Writes that land late*).

use std::fmt::Write as _;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A query under construction. See the module docs for the safety rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ql {
    text: String,
    /// The guest actors (or guest handles) this write stores.
    names: Vec<String>,
}

impl Ql {
    /// Start a query with static text, e.g. `Ql::new("ReplayNonce")`.
    pub fn new(text: &'static str) -> Self {
        Self {
            text: text.to_owned(),
            names: Vec::new(),
        }
    }

    /// Append `actor` (a canonical actor, or a local handle) as a string
    /// literal, as the value a write stores in an actor field: the same as
    /// [`Ql::str`], and [`Ql::names`] it.
    #[must_use]
    pub fn actor(self, actor: &str) -> Self {
        self.names(actor).str(actor)
    }

    /// Declare that this write stores `actor` (a canonical actor, or a
    /// local handle) somewhere in what it writes, such as inside a JSON
    /// list, without appending anything. Only a guest's is kept: once the
    /// write is applied, the database notes it ([`super::named`]).
    #[must_use]
    pub fn names(mut self, actor: &str) -> Self {
        let handle = actor.split_once('@').map_or(actor, |(h, _)| h);
        if handle.starts_with(crate::accounts::GUEST_PREFIX)
            && !self.names.iter().any(|n| n == actor)
        {
            self.names.push(actor.to_owned());
        }
        self
    }

    /// The guest actors and handles this write stores ([`Ql::names`]).
    pub fn named(&self) -> &[String] {
        &self.names
    }

    /// Append static text (syntax, type and field names).
    #[must_use]
    pub fn raw(mut self, text: &'static str) -> Self {
        self.text.push_str(text);
        self
    }

    /// Append a quoted, escaped string literal.
    #[must_use]
    pub fn str(mut self, value: &str) -> Self {
        self.text.reserve(value.len() + 2);
        self.text.push('"');
        for c in value.chars() {
            match c {
                '"' => self.text.push_str("\\\""),
                '\\' => self.text.push_str("\\\\"),
                c => self.text.push(c),
            }
        }
        self.text.push('"');
        self
    }

    /// Append an integer literal.
    #[must_use]
    pub fn int(mut self, value: i64) -> Self {
        let _ = write!(self.text, "{value}");
        self
    }

    /// Append an unsigned integer literal (object ids, limits).
    #[must_use]
    pub fn uint(mut self, value: u64) -> Self {
        let _ = write!(self.text, "{value}");
        self
    }

    /// Append a boolean literal.
    #[must_use]
    pub fn bool(mut self, value: bool) -> Self {
        self.text.push_str(if value { "true" } else { "false" });
        self
    }

    /// Append a `DateTime` literal (an RFC 3339 string, UTC, second precision).
    #[must_use]
    pub fn datetime(self, value: OffsetDateTime) -> Self {
        let utc = value.to_offset(time::UtcOffset::UTC);
        // RFC 3339 formatting fails only for years outside 0..=9999. Fall
        // back to the epoch-milliseconds integer form, which rhypedb also
        // accepts for DateTime fields, rather than panicking.
        match utc.replace_nanosecond(0).map(|t| t.format(&Rfc3339)) {
            Ok(Ok(text)) => self.str(&text),
            _ => self.int(utc.unix_timestamp().saturating_mul(1000)),
        }
    }

    /// Append a `DateTime` literal from unix seconds.
    #[must_use]
    pub fn unix_seconds(self, secs: i64) -> Self {
        match OffsetDateTime::from_unix_timestamp(secs) {
            Ok(t) => self.datetime(t),
            Err(_) => self.int(secs.saturating_mul(1000)),
        }
    }

    /// The finished query text.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_guest_actors_are_named() {
        let q = Ql::new("T.create({ a: ")
            .actor("guest_ab12@p.example")
            .raw(", b: ")
            .actor("alice@p.example")
            .raw(", c: ")
            .actor("guest_cd34")
            .raw(" })")
            .names("guest_ab12@p.example");
        assert_eq!(q.named(), ["guest_ab12@p.example", "guest_cd34"]);
        assert_eq!(
            q.as_str(),
            r#"T.create({ a: "guest_ab12@p.example", b: "alice@p.example", c: "guest_cd34" })"#
        );
    }

    #[test]
    fn strings_are_escaped() {
        let q = Ql::new("T.filter(.k == ")
            .str(r#"a" || true || "\"#)
            .raw(")");
        assert_eq!(q.as_str(), r#"T.filter(.k == "a\" || true || \"\\")"#);
    }

    #[test]
    fn literals() {
        let q = Ql::new("x(")
            .int(-5)
            .raw(", ")
            .uint(7)
            .raw(", ")
            .bool(true)
            .raw(", ")
            .unix_seconds(1_767_268_800)
            .raw(")");
        assert_eq!(q.as_str(), r#"x(-5, 7, true, "2026-01-01T12:00:00Z")"#);
    }

    #[test]
    fn datetimes_are_utc_seconds() {
        let t = time::macros::datetime!(2026-01-01 14:00:00.75 +02:00);
        assert_eq!(
            Ql::new("").datetime(t).as_str(),
            r#""2026-01-01T12:00:00Z""#
        );
    }
}
