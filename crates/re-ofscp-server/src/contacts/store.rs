//! Contact pairs in rhypedb (`ContactPair` in `schema.rhype`): one row per
//! pair of actors, keyed `@unique` by `"{lo} {hi}"`, the two canonical
//! actors sorted. A canonical actor holds no space, so the key is
//! unambiguous.
//!
//! rhypedb has no multi-statement transaction at the pinned commit, but a
//! guarded write is a compare-and-set on its object (docs/decisions/0012,
//! *Update*). Every change here is one such write on one row: a `@unique`
//! create, an update guarded on the row's `rev` and state, or a delete.
//! `rev` is new on every write (a create, and the update to `accepted`),
//! so a guarded write decided about one state of a row never applies to
//! another: not to a later row of the same pair, and not to the same row
//! once it has changed. A row's object id names that row for its life,
//! accepted since or not, so a delete by id (guarded on the pair's key)
//! does not reach a later row of the pair. rhypedb hands out ids from a
//! counter that only moves forward while the database runs; on reopen it
//! is re-seeded past the highest id still present, so the id of a row
//! deleted while it was the highest can be handed out again after a
//! restart. A late delete by id could then reach a new row of the same
//! pair only if that row was created, after a restart, while the delete
//! was still in flight (decision 0030, *One row per pair*).

use std::sync::Arc;

use re_ofscp_types::Actor;
use serde::Deserialize;

use super::decide::View;
use crate::db::{Db, DbError, Ql, Rekeyed, doc};

/// The stored `state` values.
pub mod state {
    /// A request is outstanding.
    pub const PENDING: &str = "pending";
    /// Both have consented.
    pub const ACCEPTED: &str = "accepted";
}

/// A stored contact pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPair {
    /// `"{lo} {hi}"`.
    pub key: String,
    /// The lower canonical actor.
    pub a: String,
    /// The higher canonical actor.
    pub b: String,
    /// Who sent the request.
    pub requester: String,
    /// [`state::PENDING`] or [`state::ACCEPTED`].
    pub state: String,
    /// New on every write.
    pub rev: String,
    /// The row's object id: it names this row, as against a later row of
    /// the same pair, for its life (see the module docs for the one case,
    /// across a database restart, where rhypedb may hand it out again).
    pub id: u64,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339.
    pub updated_at: String,
}

impl StoredPair {
    /// The other party of the pair, from `me`'s side; `None` if `me` is
    /// not in it.
    pub fn other(&self, me: &str) -> Option<&str> {
        if self.a == me {
            Some(&self.b)
        } else if self.b == me {
            Some(&self.a)
        } else {
            None
        }
    }

    /// The row as `me` sees it; `None` for a state this code does not
    /// write (a damaged row, which then acts as no row).
    pub fn view(&self, me: &str) -> Option<View> {
        match self.state.as_str() {
            state::ACCEPTED => Some(View::Accepted),
            state::PENDING if self.requester == me => Some(View::Outgoing),
            state::PENDING => Some(View::Incoming),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct PairRow {
    key: String,
    a: String,
    b: String,
    requester: String,
    state: String,
    rev: String,
    created_at: String,
    updated_at: String,
}

impl PairRow {
    fn decode(self, id: u64) -> StoredPair {
        StoredPair {
            id,
            key: self.key,
            a: self.a,
            b: self.b,
            requester: self.requester,
            state: self.state,
            rev: self.rev,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// The two actors of a pair, sorted, and its key.
pub fn pair_key(x: &Actor, y: &Actor) -> (String, String, String) {
    let (x, y) = (x.to_string(), y.to_string());
    let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
    let key = format!("{lo} {hi}");
    (lo, hi, key)
}

/// What [`PairStore::create`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Created {
    /// Written (boxed: a row is far larger than [`Created::Taken`]).
    Written(Box<StoredPair>),
    /// Not written: the pair already has a row.
    Taken,
}

/// Storage for contact pairs.
#[derive(Debug, Clone)]
pub struct PairStore {
    db: Arc<Db>,
}

impl PairStore {
    /// Pairs stored in `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    async fn rows(&self, q: &Ql) -> Result<Vec<StoredPair>, DbError> {
        Ok(self
            .db
            .fetch::<PairRow>(q)
            .await?
            .into_iter()
            .map(|r| r.data.decode(r.id))
            .collect())
    }

    /// The row of the pair `x`, `y`, if any.
    pub async fn get(&self, x: &Actor, y: &Actor) -> Result<Option<StoredPair>, DbError> {
        let (_, _, key) = pair_key(x, y);
        self.by_key(&key).await
    }

    /// The pair's row as it is now (whatever `pair` was read as), if any.
    pub async fn reread(&self, pair: &StoredPair) -> Result<Option<StoredPair>, DbError> {
        self.by_key(&pair.key).await
    }

    async fn by_key(&self, key: &str) -> Result<Option<StoredPair>, DbError> {
        let q = Ql::new("ContactPair.filter(.key == ").str(key).raw(")");
        Ok(self.rows(&q).await?.into_iter().next())
    }

    /// Every row naming `actor`, at most `cap` from each side (so at most
    /// `2 * cap`), in no particular order.
    pub async fn of(&self, actor: &Actor, cap: usize) -> Result<Vec<StoredPair>, DbError> {
        let me = actor.to_string();
        let mut rows = self.side("ContactPair.filter(.a == ", &me, cap).await?;
        rows.extend(self.side("ContactPair.filter(.b == ", &me, cap).await?);
        Ok(rows)
    }

    /// How many pending rows naming `actor` someone else requested (their
    /// incoming requests), counting at most `cap` from each side.
    pub async fn incoming(&self, actor: &Actor, cap: usize) -> Result<usize, DbError> {
        let me = actor.to_string();
        let mut n = 0;
        for side in ["ContactPair.filter(.a == ", "ContactPair.filter(.b == "] {
            let q = Ql::new(side)
                .str(&me)
                .raw(" && .state == ")
                .str(state::PENDING)
                .raw(" && .requester != ")
                .str(&me)
                .raw(").limit(")
                .uint(cap as u64)
                .raw(")");
            n += self.rows(&q).await?.len();
        }
        Ok(n)
    }

    /// How many pending rows `actor` requested (their outgoing requests),
    /// counting at most `cap`.
    pub async fn outgoing(&self, actor: &Actor, cap: usize) -> Result<usize, DbError> {
        let q = Ql::new("ContactPair.filter(.requester == ")
            .str(&actor.to_string())
            .raw(" && .state == ")
            .str(state::PENDING)
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        Ok(self.rows(&q).await?.len())
    }

    /// The rows whose `a` (or `b`, as `filter` says) is `me`, at most `cap`.
    async fn side(
        &self,
        filter: &'static str,
        me: &str,
        cap: usize,
    ) -> Result<Vec<StoredPair>, DbError> {
        let q = Ql::new(filter)
            .str(me)
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        self.rows(&q).await
    }

    /// Create a `pending` row of `requester` asking `other`, at `now`
    /// (unix seconds).
    pub async fn create(
        &self,
        requester: &Actor,
        other: &Actor,
        now: i64,
    ) -> Result<Created, DbError> {
        let (lo, hi, key) = pair_key(requester, other);
        let rev = doc::new_id("rev_")?;
        let q = Ql::new("ContactPair.create({ key: ")
            .str(&key)
            .raw(", a: ")
            .actor(&lo)
            .raw(", b: ")
            .actor(&hi)
            .raw(", requester: ")
            .actor(&requester.to_string())
            .raw(", state: ")
            .str(state::PENDING)
            .raw(", rev: ")
            .str(&rev)
            .raw(", created_at: ")
            .unix_seconds(now)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(" })");
        match self.db.write_one_object_as::<PairRow>(&q).await {
            Ok(rows) => match rows.into_iter().next() {
                Some(row) => Ok(Created::Written(Box::new(row.data.decode(row.id)))),
                None => Err(DbError::Decode("a create returned nothing".to_owned())),
            },
            // The pair has a row, or another create of it won at commit.
            Err(DbError::Conflict(_) | DbError::Contended(_)) => Ok(Created::Taken),
            Err(e) => Err(e),
        }
    }

    /// Make `pair` accepted at `now`, with a new `rev`, if it is still
    /// that same pending row: the accepted row, or `None` if it changed
    /// meanwhile.
    pub async fn accept(&self, pair: &StoredPair, now: i64) -> Result<Option<StoredPair>, DbError> {
        let rev = doc::new_id("rev_")?;
        let q = Ql::new("ContactPair.filter(.key == ")
            .str(&pair.key)
            .raw(" && .rev == ")
            .str(&pair.rev)
            .raw(" && .state == ")
            .str(state::PENDING)
            .raw(" && .requester == ")
            .str(&pair.requester)
            .raw(").update({ state: ")
            .str(state::ACCEPTED)
            .raw(", rev: ")
            .str(&rev)
            .raw(", updated_at: ")
            .unix_seconds(now)
            .raw(" })");
        Ok(self
            .db
            .write_one_object_as::<PairRow>(&q)
            .await?
            .into_iter()
            .next()
            .map(|r| r.data.decode(r.id)))
    }

    /// Re-key `pair`, while it is still that same row (its `rev`), from
    /// `from` to `to`, with a new `rev` and its state, requester (as
    /// re-keyed) and times kept: a guest upgrade's (§4.8.1). The other
    /// party stays; the key is sorted again. [`Rekeyed::Taken`] when `to`
    /// and the other party have a row already; [`Rekeyed::Changed`] too
    /// when `pair` does not name `from`.
    pub async fn rekey(
        &self,
        pair: &StoredPair,
        from: &str,
        to: &str,
    ) -> Result<Rekeyed<StoredPair>, DbError> {
        let Some(other) = pair.other(from) else {
            return Ok(Rekeyed::Changed);
        };
        let (lo, hi) = if to <= other {
            (to, other)
        } else {
            (other, to)
        };
        let requester = if pair.requester == from {
            to
        } else {
            pair.requester.as_str()
        };
        let rev = doc::new_id("rev_")?;
        // The other party may be a local guest: an update of the one row
        // the `@unique` key selects, its `rev` kept as the compare-and-set
        // (`Ql::update_one`; docs/decisions/0040, *Which writes are
        // guarded*).
        let filter = Ql::new(".key == ")
            .str(&pair.key)
            .raw(" && .rev == ")
            .str(&pair.rev);
        let set = Ql::new("key: ")
            .str(&format!("{lo} {hi}"))
            .raw(", a: ")
            .actor(lo)
            .raw(", b: ")
            .actor(hi)
            .raw(", requester: ")
            .actor(requester)
            .raw(", rev: ")
            .str(&rev);
        let q = Ql::update_one("ContactPair", filter, set);
        match self.db.write_one_object_as::<PairRow>(&q).await {
            Ok(rows) => Ok(rows
                .into_iter()
                .next()
                .map_or(Rekeyed::Changed, |r| Rekeyed::Moved(r.data.decode(r.id)))),
            Err(DbError::Conflict(_)) => Ok(Rekeyed::Taken),
            Err(e) => Err(e),
        }
    }

    /// Delete `pair` if it is still that same row (its `rev`), whatever
    /// its state. Idempotent.
    pub async fn delete_exact(&self, pair: &StoredPair) -> Result<(), DbError> {
        let q = Ql::new("ContactPair.filter(.key == ")
            .str(&pair.key)
            .raw(" && .rev == ")
            .str(&pair.rev)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Delete the row of the pair `x`, `y`, whatever it holds. Idempotent.
    pub async fn delete(&self, x: &Actor, y: &Actor) -> Result<(), DbError> {
        let (_, _, key) = pair_key(x, y);
        let q = Ql::new("ContactPair.filter(.key == ")
            .str(&key)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Delete `pair`, the row as read, if it is still there: by its object
    /// id, guarded on its key, so it applies whether or not the row was
    /// accepted since, and not to a later row of the pair (one made after
    /// an unblock, or after a removal; but see the module docs on ids
    /// across a restart), nor to
    /// the row if it was ever re-keyed to another pair. Idempotent. What a
    /// block deletes (§6.8 item 1).
    pub async fn delete_instance(&self, pair: &StoredPair) -> Result<(), DbError> {
        let q = Ql::new("ContactPair.get(")
            .uint(pair.id)
            .raw(").filter(.key == ")
            .str(&pair.key)
            .raw(").delete()");
        // A conflict with a concurrent write (an accept) is retried; an
        // object gone already was deleted by someone else, the outcome.
        match self.db.write_one_object(&q).await {
            Ok(_) | Err(DbError::Vanished(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Delete `pair` if it is still that same pending request: the same
    /// `rev`, still `pending`, from the same requester. A row accepted
    /// since, or created since by anyone, is left alone (re-read it to
    /// learn which). Idempotent.
    pub async fn delete_pending(&self, pair: &StoredPair) -> Result<(), DbError> {
        let q = Ql::new("ContactPair.filter(.key == ")
            .str(&pair.key)
            .raw(" && .rev == ")
            .str(&pair.rev)
            .raw(" && .state == ")
            .str(state::PENDING)
            .raw(" && .requester == ")
            .str(&pair.requester)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(s: &str) -> Actor {
        Actor::parse_canonical(s).unwrap()
    }

    fn pair(requester: &str, state: &str) -> StoredPair {
        StoredPair {
            key: "alice@a.com bob@b.com".to_owned(),
            a: "alice@a.com".to_owned(),
            b: "bob@b.com".to_owned(),
            requester: requester.to_owned(),
            state: state.to_owned(),
            rev: "rev_1".to_owned(),
            id: 1,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn keys_sort_the_actors_so_each_pair_has_one() {
        let (alice, bob) = (actor("alice@a.com"), actor("bob@b.com"));
        assert_eq!(pair_key(&alice, &bob), pair_key(&bob, &alice));
        let (lo, hi, key) = pair_key(&bob, &alice);
        assert_eq!((lo.as_str(), hi.as_str()), ("alice@a.com", "bob@b.com"));
        assert_eq!(key, "alice@a.com bob@b.com");
        // The same handle on two providers is two actors.
        let (_, _, k) = pair_key(&actor("bob@a.com"), &bob);
        assert_eq!(k, "bob@a.com bob@b.com");
    }

    #[test]
    fn each_side_sees_its_own_direction() {
        let p = pair("alice@a.com", state::PENDING);
        assert_eq!(p.view("alice@a.com"), Some(View::Outgoing));
        assert_eq!(p.view("bob@b.com"), Some(View::Incoming));
        assert_eq!(p.other("alice@a.com"), Some("bob@b.com"));
        assert_eq!(p.other("bob@b.com"), Some("alice@a.com"));
        assert_eq!(p.other("carol@a.com"), None);
        let p = pair("alice@a.com", state::ACCEPTED);
        assert_eq!(p.view("bob@b.com"), Some(View::Accepted));
        assert_eq!(pair("alice@a.com", "weird").view("bob@b.com"), None);
    }
}
