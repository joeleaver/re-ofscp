//! The guest guard: no row the re-keying registry would move for a local
//! guest commits once the guest's re-keying has begun (§4.8.1;
//! docs/decisions/0040).
//!
//! A write that stores a local guest ([`Ql::actor`], [`Ql::names`]), or
//! writes into a conversation with one ([`Ql::guarded_on`]), is sent as a
//! `transaction { .. }` block whose first statements are a guard per guest
//! ([`guard`]): a point write of the guest's `User` row that holds while
//! the row is a guest's not being re-keyed, and writes the `guest: true`
//! the row already holds. An upgrade begins re-keying by setting the
//! guest's status to `rekeying`, a write of the same row, so the two
//! commits are ordered: a write that commits first is in every snapshot
//! the re-keying pass reads, and one that would commit after aborts with
//! nothing applied, however late the database applies it.
//!
//! A refused write is answered by what became of the guest: a guest being
//! re-keyed is [`DbError::GuestUpgrading`]; one whose upgrade finished (its
//! row gone, its tombstone naming what it became) is
//! [`DbError::GuestUpgraded`]. A guest with no row and no tombstone (never
//! made) can never be upgraded, and its write is sent without a guard
//! (decision 0040, *Residual cases*).
//!
//! The guest's `User` id is cached by handle, boundedly: ids are never
//! reused, and a cached id whose row is gone fails the guard and is looked
//! up again.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use re_ofscp_types::{Actor, Authority};
use rhypedb_client::{QueryResult, TxnOpResult};
use serde::Deserialize;

use super::{Db, DbError, Ql};
use crate::accounts::GUEST_PREFIX;
use crate::accounts::store::status;

/// How rhypedb begins the message for a transaction a guard aborted; the
/// statement's index (from 0) follows. `tests/db.rs` pins it against a
/// real server.
const GUARD_REJECTED_PREFIX: &str = "engine error: transaction aborted: the guard of operation ";

/// How often a guarded write is sent while a guest's guard keeps failing
/// though the guest, looked up again, is not being re-keyed (a cached id
/// gone stale, or an upgrade stepping back from re-keying meanwhile).
const ATTEMPTS: usize = 4;

/// Cached guest ids, at most; the cache is emptied when it is full.
const CACHE_MAX: usize = 4096;

/// The local guests' `User` ids, by handle.
#[derive(Debug)]
pub struct GuestGuard {
    /// This provider's authority: only its guests are guarded.
    local: Authority,
    ids: Mutex<HashMap<String, u64>>,
}

/// What a guest is, for a write that depends on it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fate {
    /// A guest not being re-keyed: its writes are guarded on its row.
    Live(u64),
    /// No row and no tombstone: nothing to guard.
    Absent,
    /// Being re-keyed by an upgrade that has not finished.
    Upgrading,
    /// Claimed or merged into `target` (a handle).
    Upgraded(String),
}

#[derive(Deserialize)]
struct UserRow {
    status: String,
}

/// The guard statement for the guest whose `User` row is `id`: it holds
/// while the row is a guest's not being re-keyed ([`status::REKEYING`]),
/// and writes only the `guest: true` it found, so it changes no value.
pub fn guard(id: u64) -> Ql {
    Ql::new("User.get(")
        .uint(id)
        .raw(").filter(.guest == true && .status != ")
        .str(status::REKEYING)
        .raw(").update({ guest: true })")
}

/// The index of the statement whose guard aborted a transaction, if `e`
/// says one did.
pub fn rejected_at(e: &DbError) -> Option<usize> {
    let DbError::Query(msg) = e else {
        return None;
    };
    let rest = msg.strip_prefix(GUARD_REJECTED_PREFIX)?;
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

impl GuestGuard {
    /// A guard for the guests of `local`.
    pub fn new(local: Authority) -> Self {
        Self {
            local,
            ids: Mutex::new(HashMap::new()),
        }
    }

    fn ids(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        // Nothing panics while holding it.
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The handles of the local guests among `names` (canonical actors or
    /// local handles), each once. A remote actor is never a local guest,
    /// whatever its handle looks like (security requirement 1).
    pub fn local_guests<'a>(&self, names: impl IntoIterator<Item = &'a String>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for n in names {
            let handle = if n.contains('@') {
                match Actor::parse_canonical(n) {
                    Ok(a) if a.is_local_to(&self.local) => a.handle().to_owned(),
                    _ => continue,
                }
            } else {
                n.clone()
            };
            if handle.starts_with(GUEST_PREFIX) && !out.contains(&handle) {
                out.push(handle);
            }
        }
        out
    }

    fn cached(&self, guest: &str) -> Option<u64> {
        self.ids().get(guest).copied()
    }

    fn forget(&self, guests: &[String]) {
        let mut ids = self.ids();
        for g in guests {
            ids.remove(g);
        }
    }

    fn remember(&self, guest: &str, id: u64) {
        let mut ids = self.ids();
        if ids.len() >= CACHE_MAX {
            ids.clear();
        }
        ids.insert(guest.to_owned(), id);
    }
}

/// What the write in a guarded transaction is, for the answer it gives.
enum Statement {
    /// A point write: answered as it is alone.
    Point,
    /// An [`Ql::update_one`]: answered as the filtered update is, a list.
    UpdateOne,
}

impl Db {
    /// What `guest` (a local guest's handle) is: its cached id, or as read.
    async fn fate(&self, guest: &str, cached: bool) -> Result<Fate, DbError> {
        if cached && let Some(id) = self.guests.cached(guest) {
            return Ok(Fate::Live(id));
        }
        let q = Ql::new("User.filter(.handle == ")
            .str(guest)
            .raw(" && .guest == true)");
        if let Some(row) = self.fetch::<UserRow>(&q).await?.pop() {
            if row.data.status == status::REKEYING {
                return Ok(Fate::Upgrading);
            }
            self.guests.remember(guest, row.id);
            return Ok(Fate::Live(row.id));
        }
        // The tombstone is written before the guest's row is deleted, so
        // a row found gone here has its tombstone by now, if it has one.
        Ok(match crate::upgrade::tombstone::find(self, guest).await? {
            Some(t) => Fate::Upgraded(t.target),
            None => Fate::Absent,
        })
    }

    /// The guards for `guests`, or the refusal one of them answers.
    async fn guards(&self, guests: &[String], cached: bool) -> Result<Vec<Ql>, DbError> {
        let mut guards = Vec::with_capacity(guests.len());
        for g in guests {
            match self.fate(g, cached).await? {
                Fate::Live(id) => guards.push(guard(id)),
                Fate::Absent => {}
                Fate::Upgrading => return Err(DbError::GuestUpgrading(g.clone())),
                Fate::Upgraded(target) => {
                    return Err(DbError::GuestUpgraded {
                        guest: g.clone(),
                        target,
                    });
                }
            }
        }
        Ok(guards)
    }

    /// Send `q`, a write that stores or depends on the local guests
    /// `guests`, guarded on each of them ([`guard`]). The answer is what
    /// `q` answers sent alone: a filtered update ([`Ql::update_one`]) whose
    /// object no longer matches answers an empty list, as it would.
    pub(super) async fn guarded(&self, q: &Ql, guests: &[String]) -> Result<QueryResult, DbError> {
        let kind = if q.is_update_one() {
            Statement::UpdateOne
        } else if q.is_point_write() {
            Statement::Point
        } else {
            debug_assert!(
                false,
                "a write naming a local guest is not a point write: {}",
                q.as_str()
            );
            return Err(DbError::Query(
                "a write that names a local guest must be a point write or Ql::update_one"
                    .to_owned(),
            ));
        };
        let mut cached = true;
        for _ in 0..ATTEMPTS {
            let guards = self.guards(guests, cached).await?;
            let statement = match q.update_one_ids() {
                Some(read) => match self.read(&read).await?.into_objects().as_slice() {
                    // Nothing matches: the filtered update writes nothing.
                    [] => return Ok(QueryResult::Objects(Vec::new())),
                    [one] => q.update_one_at(one.id).ok_or_else(|| {
                        DbError::Query("an update of one object lost its parts".to_owned())
                    })?,
                    many => {
                        return Err(DbError::Query(format!(
                            "an update of one object matched {}",
                            many.len()
                        )));
                    }
                },
                None => q.as_str().to_owned(),
            };
            if guards.is_empty() {
                // Every guest is absent (never made): unguarded.
                return self.send(&statement, q.named()).await.map(|r| match kind {
                    Statement::UpdateOne => QueryResult::Objects(r.into_objects()),
                    Statement::Point => r,
                });
            }
            let text = Ql::transaction(&guards, &statement);
            match self.send(&text, q.named()).await {
                Ok(QueryResult::Transaction(t)) => {
                    let result = t.results.into_iter().nth(guards.len());
                    return Ok(answer(result, &kind));
                }
                Ok(other) => {
                    return Err(DbError::Decode(format!(
                        "a guarded write answered {} objects, not a transaction",
                        other.into_objects().len()
                    )));
                }
                Err(e) => match rejected_at(&e) {
                    // The write's own filter (an update of one object):
                    // the object changed since it was read, and is
                    // skipped, as the filtered update would skip it.
                    Some(i) if i >= guards.len() => return Ok(QueryResult::Objects(Vec::new())),
                    // A guest's guard: re-keying, or its row gone, or a
                    // stale cached id. Look again.
                    Some(_) => {
                        self.guests.forget(guests);
                        cached = false;
                    }
                    None => return Err(e),
                },
            }
        }
        Err(DbError::Contended(format!(
            "a write naming guests {guests:?}: their guards kept failing"
        )))
    }
}

/// The answer the write alone gives, from its result in a transaction.
fn answer(r: Option<TxnOpResult>, kind: &Statement) -> QueryResult {
    let object = match r {
        Some(TxnOpResult::Created { object, .. } | TxnOpResult::Updated { object, .. }) => object,
        _ => None,
    };
    match (kind, object) {
        (Statement::UpdateOne, o) => QueryResult::Objects(o.into_iter().collect()),
        (Statement::Point, Some(o)) => QueryResult::Single(o),
        (Statement::Point, None) => QueryResult::Done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn local() -> Authority {
        Authority::parse_canonical("p.example").unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn only_local_guests_are_guarded() {
        let g = GuestGuard::new(local());
        let given = names(&[
            "guest_a@p.example",
            "guest_b@q.example",
            "guest_c",
            "bob@p.example",
            "guest_a",
            "not an actor@",
        ]);
        assert_eq!(g.local_guests(&given), names(&["guest_a", "guest_c"]));
    }

    #[test]
    fn the_guard_holds_unless_the_guest_is_being_re_keyed() {
        assert_eq!(
            guard(42).as_str(),
            r#"User.get(42).filter(.guest == true && .status != "rekeying").update({ guest: true })"#
        );
        // A guard stores no actor: it passes the declaration check.
        crate::db::declared::check(&guard(42), crate::upgrade::actor_fields::all());
    }

    #[test]
    fn a_guards_rejection_names_its_statement() {
        let e = |m: &str| DbError::Query(m.to_owned());
        assert_eq!(
            rejected_at(&e(
                "engine error: transaction aborted: the guard of operation 1 rejected its object"
            )),
            Some(1)
        );
        assert_eq!(
            rejected_at(&e(
                "engine error: transaction aborted: the guard of operation 12 rejected its object"
            )),
            Some(12)
        );
        assert_eq!(rejected_at(&e("engine error: something else")), None);
        assert_eq!(
            rejected_at(&e(
                "engine error: transaction aborted: the guard of operation x"
            )),
            None
        );
        assert_eq!(rejected_at(&DbError::Contended("x".to_owned())), None);
    }

    #[test]
    fn the_cache_is_bounded() {
        let g = GuestGuard::new(local());
        for i in 0..CACHE_MAX + 1 {
            g.remember(&format!("guest_{i}"), i as u64);
        }
        assert!(g.ids().len() <= CACHE_MAX);
        assert_eq!(
            g.cached(&format!("guest_{CACHE_MAX}")),
            Some(CACHE_MAX as u64)
        );
        g.forget(&names(&[&format!("guest_{CACHE_MAX}")]));
        assert_eq!(g.cached(&format!("guest_{CACHE_MAX}")), None);
    }

    #[test]
    fn a_transactions_answer_is_the_lone_statements() {
        // (Objects are pinned against a real server: tests/db.rs.)
        assert!(matches!(
            answer(Some(TxnOpResult::Deleted), &Statement::Point),
            QueryResult::Done
        ));
        assert!(matches!(
            answer(None, &Statement::UpdateOne),
            QueryResult::Objects(v) if v.is_empty()
        ));
    }
}
