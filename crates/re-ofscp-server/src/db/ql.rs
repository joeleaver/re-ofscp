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
//! [`Ql::names`]), and a write into a conversation with a guest says so
//! with [`Ql::guarded_on`]. The [`Db`](super::Db) sends a write that stores
//! or depends on a local guest as a transaction guarded on the guest not
//! being re-keyed by its upgrade ([`super::guest_guard`]; docs/decisions/0040).
//! A transaction takes only point writes, so such a write must be one
//! (`T.create(..)`, or `T.get(id)` and a write), or an update of the one
//! object a `@unique` field selects, built with [`Ql::update_one`].
//! (Until the fence is retired, the database also notes the guest actors a
//! write stored once it is over: [`super::named`].)

use std::fmt::Write as _;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A query under construction. See the module docs for the safety rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ql {
    text: String,
    /// The guest actors (or guest handles) this write stores.
    names: Vec<String>,
    /// The guest actors (or guest handles) this write is guarded on
    /// without storing them ([`Ql::guarded_on`]).
    guards: Vec<String>,
    /// Set by [`Ql::update_one`]: the update's parts, so that it can be
    /// sent as a point write.
    one: Option<UpdateOne>,
}

/// The parts of an [`Ql::update_one`], each built as a [`Ql`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpdateOne {
    table: &'static str,
    filter: String,
    set: String,
}

/// Whether `actor` (a canonical actor, or a local handle) is a guest's,
/// by its handle. Whether it is a *local* guest is the database's to say
/// ([`super::guest_guard`]).
fn is_guest(actor: &str) -> bool {
    let handle = actor.split_once('@').map_or(actor, |(h, _)| h);
    handle.starts_with(crate::accounts::GUEST_PREFIX)
}

/// Add `actor` to `list` if it is a guest's and not there yet.
fn add_guest(list: &mut Vec<String>, actor: &str) {
    if is_guest(actor) && !list.iter().any(|n| n == actor) {
        list.push(actor.to_owned());
    }
}

impl Ql {
    /// Start a query with static text, e.g. `Ql::new("ReplayNonce")`.
    pub fn new(text: &'static str) -> Self {
        Self {
            text: text.to_owned(),
            names: Vec::new(),
            guards: Vec::new(),
            one: None,
        }
    }

    /// `{table}.filter({filter}).update({ {set} })`: an update of the one
    /// object, if any, that `filter` selects, which must compare a
    /// `@unique` field. Sent as is when it names no local guest. Storing
    /// one, it is sent as a point write instead: the database reads the
    /// object's id, then writes `{table}.get(id).filter({filter})
    /// .update(..)` after the guest's guard, in one transaction
    /// ([`super::guest_guard`]). An object that no longer matches by then
    /// is not written, as the filtered update would skip it. `filter` and
    /// `set` are fragments built as any [`Ql`] is, and what they declare,
    /// this write declares.
    pub fn update_one(table: &'static str, filter: Ql, set: Ql) -> Self {
        let mut q = Self::new(table)
            .raw(".filter(")
            .append(&filter)
            .raw(").update({ ")
            .append(&set)
            .raw(" })");
        q.one = Some(UpdateOne {
            table,
            filter: filter.text,
            set: set.text,
        });
        q
    }

    /// Append `other`'s text (built as any [`Ql`] is), declaring what it
    /// declares and guarded on what it is guarded on.
    #[must_use]
    pub fn append(mut self, other: &Ql) -> Self {
        self.text.push_str(&other.text);
        for n in &other.names {
            add_guest(&mut self.names, n);
        }
        for n in &other.guards {
            add_guest(&mut self.guards, n);
        }
        self
    }

    /// For an [`Ql::update_one`], the read of what it updates.
    pub(super) fn update_one_ids(&self) -> Option<Ql> {
        let one = self.one.as_ref()?;
        let mut q = Self::new(one.table).raw(".filter(");
        q.text.push_str(&one.filter);
        Some(q.raw(")"))
    }

    /// For an [`Ql::update_one`], the update as a point write of object
    /// `id`, its filter kept as the statement's guard.
    pub(super) fn update_one_at(&self, id: u64) -> Option<String> {
        let one = self.one.as_ref()?;
        let mut text = Self::new(one.table)
            .raw(".get(")
            .uint(id)
            .raw(").filter(")
            .text;
        text.push_str(&one.filter);
        text.push_str(").update({ ");
        text.push_str(&one.set);
        text.push_str(" })");
        Some(text)
    }

    /// Whether this is built by [`Ql::update_one`].
    pub(super) fn is_update_one(&self) -> bool {
        self.one.is_some()
    }

    /// Whether this is one point write, as a transaction takes it:
    /// `T.create(..)`, or `T.get(id)` and a write (`update`, `delete`,
    /// `link`, `unlink`).
    pub fn is_point_write(&self) -> bool {
        let rest = self
            .text
            .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        if rest.len() == self.text.len() {
            return false;
        }
        rest.starts_with(".create(")
            || (rest.starts_with(".get(")
                && [").update(", ").delete()", ").link(", ").unlink("]
                    .iter()
                    .any(|w| rest.contains(w)))
    }

    /// A `transaction { .. }` block of `guards`, then `statement` (a point
    /// write built by this module, as a [`Ql`] or by
    /// [`Ql::update_one_at`]).
    pub(super) fn transaction(guards: &[Ql], statement: &str) -> String {
        let mut text = String::from("transaction { ");
        for g in guards {
            text.push_str(&g.text);
            text.push_str("; ");
        }
        text.push_str(statement);
        text.push_str("; }");
        text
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
    /// list, without appending anything. Only a guest's is kept: a local
    /// guest's guards the write ([`super::guest_guard`]). Declare only
    /// what an actor field of the write stores: debug builds hold every
    /// write to that, both ways ([`super::declared`]).
    #[must_use]
    pub fn names(mut self, actor: &str) -> Self {
        add_guest(&mut self.names, actor);
        self
    }

    /// The guest actors and handles this write stores ([`Ql::names`]).
    pub fn named(&self) -> &[String] {
        &self.names
    }

    /// Guard this write on `actor` (a canonical actor, or a local handle)
    /// without saying that it stores it: a write into a conversation with
    /// a guest, keyed by the conversation's `dmId` (docs/decisions/0040,
    /// *Which writes are guarded*). Only a guest's is kept, and only a
    /// local guest's guards the write ([`super::guest_guard`]). Like a
    /// declaration, it requires a point write or an [`Ql::update_one`].
    #[must_use]
    pub fn guarded_on(mut self, actor: &str) -> Self {
        add_guest(&mut self.guards, actor);
        self
    }

    /// [`Ql::guarded_on`] each of `actors`.
    #[must_use]
    pub fn guarded_on_all<S: AsRef<str>>(self, actors: &[S]) -> Self {
        actors.iter().fold(self, |q, a| q.guarded_on(a.as_ref()))
    }

    /// The guests this write is guarded on without storing them
    /// ([`Ql::guarded_on`]).
    pub fn guarded(&self) -> &[String] {
        &self.guards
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
    fn guards_are_kept_apart_from_what_is_stored() {
        let q = Ql::new("Message.create({ author: ")
            .actor("bob@p.example")
            .raw(" })")
            .guarded_on("guest_ab@p.example")
            .guarded_on("alice@p.example")
            .guarded_on("guest_ab@p.example");
        assert!(q.named().is_empty());
        assert_eq!(q.guarded(), ["guest_ab@p.example"]);
    }

    #[test]
    fn an_update_of_one_object_becomes_a_point_write() {
        let q = Ql::update_one(
            "Block",
            Ql::new(".key == ").str("k\"").raw(" && .rev == ").str("r1"),
            Ql::new("owner: ")
                .actor("guest_ab@p.example")
                .raw(", rev: ")
                .str("r2"),
        );
        assert_eq!(
            q.as_str(),
            r#"Block.filter(.key == "k\"" && .rev == "r1").update({ owner: "guest_ab@p.example", rev: "r2" })"#
        );
        assert_eq!(q.named(), ["guest_ab@p.example"]);
        assert!(q.is_update_one());
        assert_eq!(
            q.update_one_ids().map(|r| r.as_str().to_owned()),
            Some(r#"Block.filter(.key == "k\"" && .rev == "r1")"#.to_owned())
        );
        assert_eq!(
            q.update_one_at(7),
            Some(
                r#"Block.get(7).filter(.key == "k\"" && .rev == "r1").update({ owner: "guest_ab@p.example", rev: "r2" })"#
                    .to_owned()
            )
        );
        assert!(!q.is_point_write());
        let plain = Ql::new("Block.filter(.key == ").str("k").raw(")");
        assert!(!plain.is_update_one());
        assert_eq!(plain.update_one_ids(), None);
        assert_eq!(plain.update_one_at(7), None);
    }

    #[test]
    fn point_writes_are_told_apart() {
        assert!(Ql::new("Message.create({ a: 1 })").is_point_write());
        assert!(Ql::new("Message.get(4).update({ a: 1 })").is_point_write());
        assert!(Ql::new("Message.get(4).delete()").is_point_write());
        assert!(Ql::new("Group.get(4).link(.members, User.get(5))").is_point_write());
        assert!(!Ql::new("Message.get(4)").is_point_write());
        assert!(!Ql::new("Message.create_batch([])").is_point_write());
        assert!(!Ql::new("Message.filter(.a == 1).update({ a: 2 })").is_point_write());
        assert!(!Ql::new("Message.filter(.a == 1).delete()").is_point_write());
        assert!(!Ql::new(".create(").is_point_write());
    }

    #[test]
    fn a_transaction_puts_the_guards_first() {
        assert_eq!(
            Ql::transaction(
                &[
                    Ql::new("A.get(1).update({ x: 1 })"),
                    Ql::new("A.get(2).update({ x: 1 })")
                ],
                "B.create({ y: 2 })"
            ),
            "transaction { A.get(1).update({ x: 1 }); A.get(2).update({ x: 1 }); B.create({ y: 2 }); }"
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
