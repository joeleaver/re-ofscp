//! How many blocks each account holds (`BlockCount` in `schema.rhype`;
//! docs/decisions/0038).
//!
//! rhypedb has no transaction spanning two objects at the pinned commit,
//! so the limit is kept on one row per account rather than by counting
//! `Block` rows after a write: a new block **reserves** its place first,
//! with a compare-and-set that bumps `count` only while it is under the
//! limit and its `rev` is the one read, and writes its row only then. So a
//! block the limit refuses is never written, and of concurrent blocks at
//! the limit exactly as many succeed as there is room for. Every other
//! change of an account's rows moves its count the same way: an unblock
//! [`BlockCounts::release`]s after its delete, and a guest merge
//! [`BlockCounts::add`]s before it moves blocks in.
//!
//! **Invariant:** every write that adds or removes an owner's row runs
//! after that owner's count exists ([`BlockCounts::ensure`]), and moves
//! the count on the safe side of the write: up before a row is added,
//! down after one is removed. So a crash or an answer lost in between
//! leaves the count *over* the rows, never under: it refuses early, and
//! never lets an account past the limit.
//!
//! **Reconcile:** an over-count matters only at the limit, so that is where
//! it is looked for. A reservation refused at the limit counts the rows;
//! a count that stays at the same `rev`, with the same number of rows, for
//! [`GRACE_SECS`] has nothing in flight and is set to the rows. The look is
//! noted on the count's row, so an account at the limit reads its rows at
//! most once per grace while nothing changes.

use std::sync::Arc;

use re_ofscp_types::Actor;
use serde::Deserialize;

use super::store::BlockStore;
use crate::db::{Db, DbError, Ql, doc};

/// Tries at a compare-and-set on a count that others write meanwhile.
const ATTEMPTS: usize = 16;

/// How long a count must stay unchanged, its rows too, before a look at
/// the limit corrects it to the rows (*Reconcile*). Far longer than any
/// block or unblock takes between its count's write and its row's: each
/// query gives up after [`crate::db::QUERY_TIMEOUT`], and one the server
/// still applies after that lands within
/// [`crate::upgrade::RESUME_AFTER_SECS`].
pub const GRACE_SECS: i64 = 600;

/// An account's count, as read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Count {
    /// Blocks held and in flight.
    pub count: i64,
    /// New on every change of `count`.
    pub rev: String,
    /// The `rev` the last look at the rows saw; empty for none.
    seen_rev: String,
    /// The rows that look counted.
    seen_rows: i64,
    /// When it looked (unix seconds).
    seen_at: i64,
}

/// What [`BlockCounts::reserve`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserve {
    /// One place reserved: the block may be written.
    Reserved,
    /// The account holds the limit already; nothing reserved.
    Full,
}

/// The block counts.
#[derive(Debug, Clone)]
pub struct BlockCounts {
    db: Arc<Db>,
    blocks: BlockStore,
}

fn count_of(owner: &Actor) -> Ql {
    Ql::new("BlockCount.filter(.owner == ").str(&owner.to_string())
}

fn to_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl BlockCounts {
    /// Counts in `db`, made and checked from the rows of `blocks`.
    pub fn new(db: Arc<Db>, blocks: BlockStore) -> Self {
        Self { db, blocks }
    }

    /// `owner`'s count, `None` if it has none yet.
    pub async fn get(&self, owner: &Actor) -> Result<Option<Count>, DbError> {
        let q = count_of(owner).raw(")");
        Ok(self.db.fetch::<Count>(&q).await?.pop().map(|r| r.data))
    }

    /// `owner`'s count, made from a count of its rows if it has none (an
    /// account that blocked before counts existed, or never blocked).
    ///
    /// No row of `owner`'s is added or removed while it has none, as every
    /// such write ensures it first (module docs), so the rows counted are
    /// what the count must start from. (A guest upgrade moves a guest's
    /// rows out without the guest's count, but deletes that count last,
    /// so no count of the guest is relied on afterwards: decision 0038.)
    /// Of concurrent makers one creates it (`owner` is `@unique`) and the
    /// others read it.
    pub async fn ensure(&self, owner: &Actor) -> Result<Count, DbError> {
        for _ in 0..ATTEMPTS {
            if let Some(c) = self.get(owner).await? {
                return Ok(c);
            }
            let rows = to_i64(self.blocks.list_all(owner).await?.len());
            let rev = doc::new_id("rev_")?;
            let q = Ql::new("BlockCount.create({ owner: ")
                .actor(&owner.to_string())
                .raw(", count: ")
                .int(rows)
                .raw(", rev: ")
                .str(&rev)
                .raw(", seen_rev: \"\", seen_rows: 0, seen_at: 0 })");
            match self.db.write_one_object_as::<Count>(&q).await {
                Ok(made) => {
                    if let Some(c) = made.into_iter().next() {
                        return Ok(c.data);
                    }
                }
                // Another maker won: read theirs.
                Err(DbError::Conflict(_) | DbError::Contended(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(DbError::Contended("block count".to_owned()))
    }

    /// Reserve a place for one new block of `owner`'s, unless it holds
    /// `limit` already. `now` (unix seconds) dates a look at the rows
    /// (module docs, *Reconcile*).
    pub async fn reserve(&self, owner: &Actor, limit: usize, now: i64) -> Result<Reserve, DbError> {
        let limit = to_i64(limit);
        for _ in 0..ATTEMPTS {
            let c = self.ensure(owner).await?;
            if c.count >= limit {
                if self.reconcile(owner, &c, limit, now).await? {
                    continue;
                }
                return Ok(Reserve::Full);
            }
            let next = c.count.saturating_add(1);
            if self.swap(owner, &c, next, Some(limit)).await? {
                return Ok(Reserve::Reserved);
            }
        }
        Err(DbError::Contended("block count".to_owned()))
    }

    /// Give back one place of `owner`'s: a reservation whose block was
    /// certainly not written, or a block deleted. Not below zero; nothing
    /// for an owner with no count.
    pub async fn release(&self, owner: &Actor) -> Result<(), DbError> {
        self.add(owner, -1).await
    }

    /// Move `owner`'s count by `n`, past the limit if need be (a guest
    /// merge's blocks move in whatever the count; decision 0032, *Caps*),
    /// not below zero. Nothing for an owner with no count: call
    /// [`Self::ensure`] first where one must exist.
    pub async fn add(&self, owner: &Actor, n: i64) -> Result<(), DbError> {
        if n == 0 {
            return Ok(());
        }
        for _ in 0..ATTEMPTS {
            let Some(c) = self.get(owner).await? else {
                return Ok(());
            };
            let next = c.count.saturating_add(n).max(0);
            if next == c.count || self.swap(owner, &c, next, None).await? {
                return Ok(());
            }
        }
        Err(DbError::Contended("block count".to_owned()))
    }

    /// Delete `owner`'s count: a guest's, once every block of its has
    /// moved to the account it became (decision 0032). A write that lands
    /// for the guest later makes it again, and the fence's next pass
    /// deletes that too.
    pub async fn forget(&self, owner: &Actor) -> Result<(), DbError> {
        let q = count_of(owner).raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Set `owner`'s count to `next`, with a new `rev` and no look noted,
    /// if it is still `c` (its `rev`) and, given `below`, under it.
    /// Whether it was set.
    async fn swap(
        &self,
        owner: &Actor,
        c: &Count,
        next: i64,
        below: Option<i64>,
    ) -> Result<bool, DbError> {
        let rev = doc::new_id("rev_")?;
        let q = count_of(owner).raw(" && .rev == ").str(&c.rev);
        let q = match below {
            Some(limit) => q.raw(" && .count < ").int(limit),
            None => q,
        };
        let q = q
            .raw(").update({ count: ")
            .int(next)
            .raw(", rev: ")
            .str(&rev)
            .raw(", seen_rev: \"\", seen_rows: 0, seen_at: 0 })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// At `limit`: look for a count the rows disagree with (module docs,
    /// *Reconcile*). Whether it was corrected to under `limit`, so the
    /// reservation is worth trying again.
    async fn reconcile(
        &self,
        owner: &Actor,
        c: &Count,
        limit: i64,
        now: i64,
    ) -> Result<bool, DbError> {
        let looked = c.seen_rev == c.rev;
        if looked && now.saturating_sub(c.seen_at) < GRACE_SECS {
            // Looked within the grace, and the count has not changed since.
            return Ok(false);
        }
        let rows = to_i64(self.blocks.list_all(owner).await?.len());
        if looked && c.seen_rows == rows && rows != c.count {
            // Unchanged for a grace, rows and count alike: nothing was in
            // flight, so the rows are the count.
            if !self.swap(owner, c, rows, None).await? {
                return Ok(false);
            }
            tracing::info!(
                count = c.count,
                rows,
                "corrected an account's block count from its blocks"
            );
            return Ok(rows < limit);
        }
        // Note this look, unless the count moved on meanwhile.
        let q = count_of(owner)
            .raw(" && .rev == ")
            .str(&c.rev)
            .raw(").update({ seen_rev: ")
            .str(&c.rev)
            .raw(", seen_rows: ")
            .int(rows)
            .raw(", seen_at: ")
            .int(now)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| false)
    }
}
