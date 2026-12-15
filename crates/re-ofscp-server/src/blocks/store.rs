//! Blocks in rhypedb (`Block` in `schema.rhype`): one row per (owner,
//! blocked actor), keyed `@unique` by `"{owner} {blocked}"`. A canonical
//! actor holds no space, so the key is unambiguous. `rev` is new on every
//! create, so a write meant for one block never touches a later one.
//!
//! These are the rows alone: a write that adds or removes one must also
//! move its owner's count (`super::count`; docs/decisions/0038), as
//! [`super::BlockList`] and the guest upgrade's step do.

use std::sync::Arc;

use re_ofscp_types::Actor;
use serde::Deserialize;

use crate::db::{Db, DbError, Ql, Rekeyed, doc, key_range, lookup};

/// How the `rev` of a block being unblocked begins
/// ([`BlockStore::mark_unblocking`]): `unb_{unix seconds}_{random}`.
pub const UNBLOCKING: &str = "unb_";

/// When the mark `rev` was made (unix seconds), if `rev` is a mark that
/// says so. A mark from before marks carried their time says nothing.
pub fn marked_at(rev: &str) -> Option<i64> {
    let (secs, _) = rev.strip_prefix(UNBLOCKING)?.split_once('_')?;
    secs.parse().ok()
}

/// Rows [`BlockStore::list_all`] reads per query.
const SCAN_PAGE: usize = 1000;

/// A stored block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlock {
    /// `"{owner} {blocked}"`.
    pub key: String,
    /// Who blocked (local).
    pub owner: String,
    /// Who is blocked (any actor).
    pub blocked: String,
    /// New on every create.
    pub rev: String,
    /// RFC 3339.
    pub created_at: String,
}

#[derive(Deserialize)]
struct BlockRow {
    key: String,
    owner: String,
    blocked: String,
    rev: String,
    created_at: String,
}

impl BlockRow {
    fn decode(self) -> StoredBlock {
        StoredBlock {
            key: self.key,
            owner: self.owner,
            blocked: self.blocked,
            rev: self.rev,
            created_at: self.created_at,
        }
    }
}

/// The key of `owner`'s block of `blocked`.
pub fn key(owner: &Actor, blocked: &Actor) -> String {
    format!("{owner} {blocked}")
}

/// What [`BlockStore::create`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Created {
    /// Written.
    Written(StoredBlock),
    /// Not written: the block exists already.
    Taken,
}

/// Storage for blocks.
#[derive(Debug, Clone)]
pub struct BlockStore {
    db: Arc<Db>,
}

impl BlockStore {
    /// Blocks stored in `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// The database the rows are in.
    pub fn db(&self) -> &Arc<Db> {
        &self.db
    }

    async fn rows(&self, q: &Ql) -> Result<Vec<StoredBlock>, DbError> {
        Ok(self
            .db
            .fetch::<BlockRow>(q)
            .await?
            .into_iter()
            .map(|r| r.data.decode())
            .collect())
    }

    /// `owner`'s block of `blocked`, if any.
    pub async fn get(
        &self,
        owner: &Actor,
        blocked: &Actor,
    ) -> Result<Option<StoredBlock>, DbError> {
        let q = Ql::new("Block.filter(.key == ")
            .str(&key(owner, blocked))
            .raw(")");
        Ok(self.rows(&q).await?.into_iter().next())
    }

    /// `owner`'s blocks, at most `cap`, in no particular order.
    pub async fn list(&self, owner: &Actor, cap: usize) -> Result<Vec<StoredBlock>, DbError> {
        let q = Ql::new("Block.filter(.owner == ")
            .str(&owner.to_string())
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        self.rows(&q).await
    }

    /// Every block of `owner`, however many, in no particular order. A
    /// merge may leave an owner past [`super::MAX_BLOCKS`] (docs/decisions/0032,
    /// *Caps*), so this is read in ranges of the `@unique` key
    /// ([`key_range::read_all`]): each range whole in one query, and every
    /// block that exists throughout the read found exactly once.
    pub async fn list_all(&self, owner: &Actor) -> Result<Vec<StoredBlock>, DbError> {
        let owner = owner.to_string();
        let owner = owner.as_str();
        key_range::read_all(
            SCAN_PAGE,
            |b: &StoredBlock| b.key.as_str(),
            |after, through, limit| async move {
                let q = Ql::new("Block.filter(.owner == ")
                    .str(owner)
                    .raw(" && .key > ")
                    .str(&after);
                let q = match through {
                    Some(t) => q.raw(" && .key <= ").str(&t),
                    None => q,
                };
                self.rows(&q.raw(").limit(").uint(limit).raw(")")).await
            },
        )
        .await
    }

    /// The blocks of `blocked` (whoever made them), at most `cap`, in no
    /// particular order.
    pub async fn blocking(&self, blocked: &Actor, cap: usize) -> Result<Vec<StoredBlock>, DbError> {
        let q = Ql::new("Block.filter(.blocked == ")
            .str(&blocked.to_string())
            .raw(").limit(")
            .uint(cap as u64)
            .raw(")");
        self.rows(&q).await
    }

    /// Those of `owners` who blocked `blocked`, in batched point lookups by
    /// the `@unique` key.
    pub async fn owners_blocking(
        &self,
        blocked: &Actor,
        owners: &[Actor],
    ) -> Result<Vec<String>, DbError> {
        if owners.is_empty() {
            return Ok(Vec::new());
        }
        let keys: Vec<String> = owners.iter().map(|o| key(o, blocked)).collect();
        let rows: Vec<BlockRow> =
            lookup::lookup(&self.db, "Block.filter(", ".key == ", &keys).await?;
        Ok(rows.into_iter().map(|r| r.owner).collect())
    }

    /// Record that `owner` blocks `blocked`, at `now` (unix seconds).
    pub async fn create(
        &self,
        owner: &Actor,
        blocked: &Actor,
        now: i64,
    ) -> Result<Created, DbError> {
        let rev = doc::new_id("rev_")?;
        let q = Ql::new("Block.create({ key: ")
            .str(&key(owner, blocked))
            .raw(", owner: ")
            .actor(&owner.to_string())
            .raw(", blocked: ")
            .actor(&blocked.to_string())
            .raw(", rev: ")
            .str(&rev)
            .raw(", created_at: ")
            .unix_seconds(now)
            .raw(" })");
        match self.db.write_one_object_as::<BlockRow>(&q).await {
            Ok(rows) => match rows.into_iter().next() {
                Some(row) => Ok(Created::Written(row.data.decode())),
                None => Err(DbError::Decode("a create returned nothing".to_owned())),
            },
            // The block exists, or another create of it won at commit.
            Err(DbError::Conflict(_) | DbError::Contended(_)) => Ok(Created::Taken),
            Err(e) => Err(e),
        }
    }

    /// Re-key `block`, while it is still that same row (its `rev`), to be
    /// `owner`'s block of `blocked`, with a new `rev` and its `created_at`
    /// kept: a guest upgrade's (§4.8.1), where one of the two is the
    /// guest's target. [`Rekeyed::Taken`] when that block exists already.
    pub async fn rekey(
        &self,
        block: &StoredBlock,
        owner: &str,
        blocked: &str,
    ) -> Result<Rekeyed<StoredBlock>, DbError> {
        let rev = doc::new_id("rev_")?;
        // An update of the one block the `@unique` key selects: the other
        // party may be a guest being upgraded at the same moment, so the
        // write is guarded (`Ql::update_one`, docs/decisions/0040).
        let q = Ql::update_one(
            "Block",
            Ql::new(".key == ")
                .str(&block.key)
                .raw(" && .rev == ")
                .str(&block.rev),
            Ql::new("key: ")
                .str(&format!("{owner} {blocked}"))
                .raw(", owner: ")
                .actor(owner)
                .raw(", blocked: ")
                .actor(blocked)
                .raw(", rev: ")
                .str(&rev),
        );
        match self.db.write_one_object_as::<BlockRow>(&q).await {
            Ok(rows) => Ok(rows
                .into_iter()
                .next()
                .map_or(Rekeyed::Changed, |r| Rekeyed::Moved(r.data.decode()))),
            Err(DbError::Conflict(_)) => Ok(Rekeyed::Taken),
            Err(e) => Err(e),
        }
    }

    /// Mark `block`, while it is still that same row (its `rev`), as being
    /// unblocked at `now`: a new `rev` that begins [`UNBLOCKING`] and
    /// carries `now` ([`marked_at`]). Only one of concurrent marks of one
    /// row gets it back, so only one unblock gives its place back
    /// (docs/decisions/0038). `None` when the row changed or is gone. A
    /// marked block still stands until it is deleted.
    pub async fn mark_unblocking(
        &self,
        block: &StoredBlock,
        now: i64,
    ) -> Result<Option<StoredBlock>, DbError> {
        let rev = doc::new_id("")?;
        self.swap_rev(block, &format!("{UNBLOCKING}{now}_{rev}"))
            .await
    }

    /// Take back `block`, a block whose unblock was marked long ago and
    /// never finished, while it is still that same row: a new unmarked
    /// `rev`, so the stuck unblock's delete, guarded on its mark, misses
    /// it. `None` when the row changed or is gone.
    pub async fn take_back(&self, block: &StoredBlock) -> Result<Option<StoredBlock>, DbError> {
        self.swap_rev(block, &doc::new_id("rev_")?).await
    }

    /// Set `block`'s `rev` to `rev` while it is still that same row.
    async fn swap_rev(
        &self,
        block: &StoredBlock,
        rev: &str,
    ) -> Result<Option<StoredBlock>, DbError> {
        let q = Ql::new("Block.filter(.key == ")
            .str(&block.key)
            .raw(" && .rev == ")
            .str(&block.rev)
            .raw(").update({ rev: ")
            .str(rev)
            .raw(" })");
        let rows = self.db.write_one_object_as::<BlockRow>(&q).await?;
        Ok(rows.into_iter().next().map(|r| r.data.decode()))
    }

    /// Remove `block` if it is still that same row (its `rev`).
    pub async fn delete_exact(&self, block: &StoredBlock) -> Result<(), DbError> {
        let q = Ql::new("Block.filter(.key == ")
            .str(&block.key)
            .raw(" && .rev == ")
            .str(&block.rev)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::marked_at;

    #[test]
    fn a_mark_says_when_it_was_made() {
        assert_eq!(marked_at("unb_1700000000_a_b-c"), Some(1_700_000_000));
        assert_eq!(marked_at("unb_AbC_d"), None);
        assert_eq!(marked_at("unb_AbCd"), None);
        assert_eq!(marked_at("rev_1700000000_x"), None);
    }
}
