//! A transaction of point writes, sent as written: all of them commit as
//! one, or none does (rhypedb's `transaction { .. }`; docs/decisions/0012,
//! 0040). For the few writes that must change several rows at once, such
//! as a guest upgrade taking the re-keying lease with the guest's status
//! (`upgrade::lease`).
//!
//! It is sent as it is: no statement is guarded on a guest
//! ([`super::guest_guard`]), so the caller builds whatever guards it needs
//! into the statements' own filters.

use rhypedb_client::QueryResult;

use super::guest_guard::rejected_at;
use super::{Db, DbError, Ql};

/// What a [`Db::transaction`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Txn {
    /// Every statement was applied, as one commit.
    Committed,
    /// The filter of the statement at this index (from 0) no longer held
    /// on its object, or the object was gone: nothing was applied.
    Refused(usize),
}

impl Db {
    /// Send `statements`, each a point write (`T.create(..)`, or `T.get(id)`
    /// and a write), as one transaction. A write conflict that outlasts
    /// rhypedb's own retries is [`DbError::Contended`]; nothing was applied
    /// then either.
    pub async fn transaction(&self, statements: &[Ql]) -> Result<Txn, DbError> {
        let Some((last, first)) = statements.split_last() else {
            return Ok(Txn::Committed);
        };
        if let Some(q) = statements.iter().find(|q| !q.is_point_write()) {
            return Err(DbError::Query(format!(
                "a transaction takes only point writes: {}",
                q.as_str()
            )));
        }
        match self.send(&Ql::transaction(first, last.as_str())).await {
            Ok(QueryResult::Transaction(_)) => Ok(Txn::Committed),
            Ok(other) => Err(DbError::Decode(format!(
                "a transaction answered {} objects",
                other.into_objects().len()
            ))),
            Err(e) => match rejected_at(&e) {
                Some(i) => Ok(Txn::Refused(i)),
                None => Err(e),
            },
        }
    }
}
