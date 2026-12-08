//! Blocking (spec §6.8) and DM settings (§6.9; docs/decisions/0030),
//! security requirement 9.
//!
//! - [`store`]: the `Block` rows.
//! - [`count`]: each account's count of them, which keeps the limit
//!   (docs/decisions/0038).
//! - [`prefs`]: DM settings and their `DmPreferences` rows.
//! - [`routes`]: `GET /api/me/blocks`, `PUT|DELETE
//!   /api/me/blocks/{userRef}`, `GET|PUT /api/me/dm-settings`.
//!
//! A local user may block any actor. Blocks are never federated: the
//! owner's provider holds what a block protects and is the only place it
//! can be enforced. What a block does elsewhere (privacy, notifications,
//! contact requests, and DMs once they exist) is read through the
//! [`crate::privacy::Blocks`] seam, which [`BlockList`] implements.

pub mod count;
pub mod prefs;
pub mod routes;
pub mod store;

use ofscp_core::wire::Block;
use re_ofscp_types::Actor;

use crate::contacts::store::PairStore;
use crate::db::DbError;
use crate::privacy::RelError;
use crate::privacy::seams::{Blocks, RelFuture};
use crate::timefmt;
use count::{BlockCounts, Reserve};
pub use prefs::DmSettings;
use store::{BlockStore, Created, StoredBlock, UNBLOCKING};

/// Most actors one user may block: a new block past it is refused
/// (`409`). A guest merge carries every block of the guest over, even past
/// it (docs/decisions/0032, *Caps*): blocks are safety data the user
/// chose, so only new ones are refused while the account is over, and
/// listing reads them all.
pub const MAX_BLOCKS: usize = 10_000;
/// How often a block or unblock reads again when a concurrent one changed
/// the block it met, before answering `409`.
const ATTEMPTS: usize = 8;

/// How old an unblock's mark must be before a block treats that unblock as
/// failed or dead and takes the row back: as long as a stuck guest upgrade
/// is given ([`crate::upgrade::RESUME_AFTER_SECS`]), far longer than any
/// request runs.
pub const MARK_ABANDONED_SECS: i64 = crate::upgrade::RESUME_AFTER_SECS;

/// Whether the mark `rev` was made [`MARK_ABANDONED_SECS`] or more before
/// `now`, or carries no time (made before marks carried one).
fn abandoned(rev: &str, now: i64) -> bool {
    store::marked_at(rev).is_none_or(|at| now.saturating_sub(at) >= MARK_ABANDONED_SECS)
}

/// Why a block operation failed.
#[derive(Debug, thiserror::Error)]
pub enum BlockError {
    /// Blocking yourself (`400`).
    #[error("you cannot block yourself")]
    SelfBlock,
    /// The owner blocks [`MAX_BLOCKS`] actors already (`409`).
    #[error("you block the most users this provider allows")]
    Limit,
    /// The block kept changing under the write (`409`).
    #[error("the block kept changing; retry")]
    Contended,
    /// The database failed (`500`).
    #[error(transparent)]
    Db(#[from] DbError),
}

/// Blocks.
#[derive(Debug, Clone)]
pub struct BlockList {
    store: BlockStore,
    counts: BlockCounts,
    pairs: PairStore,
}

impl BlockList {
    /// Blocks kept in `store`, counted beside them; blocking deletes the
    /// pair's contact row in `pairs`.
    pub fn new(store: BlockStore, pairs: PairStore) -> Self {
        let counts = BlockCounts::new(store.db().clone(), store.clone());
        Self {
            store,
            counts,
            pairs,
        }
    }

    /// `GET /api/me/blocks`: `owner`'s blocks, newest first: every one,
    /// even past [`MAX_BLOCKS`], which a merge may leave.
    pub async fn list(&self, owner: &Actor) -> Result<Vec<Block>, BlockError> {
        let mut rows = self.store.list_all(owner).await?;
        rows.sort_by(|x, y| {
            let at = |b: &StoredBlock| timefmt::unix(&b.created_at).unwrap_or(i64::MIN);
            at(y).cmp(&at(x)).then_with(|| x.blocked.cmp(&y.blocked))
        });
        rows.iter().map(to_wire).collect()
    }

    /// `PUT /api/me/blocks/{userRef}`: `owner` blocks `actor` at `now`.
    /// Returns the block and whether it is new (`201`) or existed (`200`).
    ///
    /// A new block first reserves its place in the owner's count, which
    /// refuses at [`MAX_BLOCKS`], and only then is written, so a block the
    /// limit refuses never stands, not even for a moment
    /// (docs/decisions/0038). A create that certainly wrote nothing (the
    /// block exists already) gives its place back; one whose outcome is
    /// unknown keeps it, an over-count the count's reconcile corrects.
    ///
    /// A block that meets one an unblock has marked (docs/decisions/0038)
    /// answers 409: that unblock is about to delete it, so answering with
    /// it would report a block that then does not stand, and the caller's
    /// retry comes after the unblock. The marked block stands meanwhile.
    /// A mark older than [`MARK_ABANDONED_SECS`] belongs to an unblock that
    /// failed or died: the block takes the row back as it is, with no new
    /// place, since the dead unblock never gave its place back.
    ///
    /// The block is written, then the pair's contact row is deleted:
    /// a contact request racing the block re-checks blocks after writing
    /// its row (`contacts::ContactBook`), so one of the two always sees the
    /// other and no row survives (docs/decisions/0030). An existing block
    /// deletes the row again, which heals a block whose earlier delete
    /// failed.
    pub async fn block(
        &self,
        owner: &Actor,
        actor: &Actor,
        now: i64,
    ) -> Result<(Block, bool), BlockError> {
        if owner == actor {
            return Err(BlockError::SelfBlock);
        }
        for _ in 0..ATTEMPTS {
            if let Some(existing) = self.store.get(owner, actor).await? {
                let existing = if existing.rev.starts_with(UNBLOCKING) {
                    if !abandoned(&existing.rev, now) {
                        // An unblock is deleting it: retry once it has.
                        return Err(BlockError::Contended);
                    }
                    match self.store.take_back(&existing).await? {
                        Some(taken) => taken,
                        None => continue,
                    }
                } else {
                    existing
                };
                self.clear_pair(&existing, owner, actor).await?;
                return Ok((to_wire(&existing)?, false));
            }
            if self.counts.reserve(owner, MAX_BLOCKS, now).await? == Reserve::Full {
                return Err(BlockError::Limit);
            }
            match self.store.create(owner, actor, now).await? {
                Created::Written(row) => {
                    self.clear_pair(&row, owner, actor).await?;
                    return Ok((to_wire(&row)?, true));
                }
                // Another request made the block first: give the place
                // back, and read it.
                Created::Taken => self.counts.release(owner).await?,
            }
        }
        Err(BlockError::Contended)
    }

    /// Delete the contact row of `owner` and `actor` that stood beside
    /// `block`, the block just written or met (§6.8 item 1).
    ///
    /// The row is read after the block, then the block is read again: if
    /// it is still the same block (its `rev`; an unblock and a new block
    /// make another), it stood all the while, so the row read stood beside
    /// it and is deleted, by id, accepted since or not
    /// (`PairStore::delete_instance`). If `owner` unblocked meanwhile,
    /// nothing is deleted: the block no longer stands, and a row read now
    /// may be one a request made after the unblock. A delete that lands
    /// late, after an unblock and a new request made a later row of the
    /// pair, removes nothing either, since that row has another id. One
    /// pass is enough: a row made after the block was written is made by a
    /// request whose own check then sees the block and deletes it
    /// (decision 0030, *Blocking*).
    async fn clear_pair(
        &self,
        block: &StoredBlock,
        owner: &Actor,
        actor: &Actor,
    ) -> Result<(), BlockError> {
        let Some(row) = self.pairs.get(owner, actor).await? else {
            return Ok(());
        };
        let standing = self.store.get(owner, actor).await?;
        if standing.is_some_and(|b| b.rev == block.rev) {
            self.pairs.delete_instance(&row).await?;
        }
        Ok(())
    }

    /// `DELETE /api/me/blocks/{userRef}`. Idempotent. Unblocking restores
    /// nothing: a contact the block removed stays removed.
    ///
    /// An unblock that finds no block writes nothing and returns at once,
    /// so it never makes the count (which can mean listing up to
    /// `MAX_BLOCKS` rows). One that finds a block makes the owner's count
    /// first if it has none; then the block is marked as being unblocked,
    /// deleted, and its place given back. Of
    /// concurrent unblocks only the one whose mark won gives it back; one
    /// that meets a block another has marked deletes it and gives nothing
    /// back (if that other crashed, an over-count). A crash after the
    /// delete over-counts too (docs/decisions/0038).
    pub async fn unblock(&self, owner: &Actor, actor: &Actor, now: i64) -> Result<(), BlockError> {
        let mut counted = false;
        for _ in 0..ATTEMPTS {
            let Some(block) = self.store.get(owner, actor).await? else {
                return Ok(());
            };
            // Before the first write. A row read before the count was made
            // is still safe to act on: the mark and the delete are guarded
            // on its rev.
            if !counted {
                self.counts.ensure(owner).await?;
                counted = true;
            }
            if block.rev.starts_with(UNBLOCKING) {
                return Ok(self.store.delete_exact(&block).await?);
            }
            if let Some(marked) = self.store.mark_unblocking(&block, now).await? {
                self.store.delete_exact(&marked).await?;
                return Ok(self.counts.release(owner).await?);
            }
        }
        Err(BlockError::Contended)
    }
}

impl Blocks for BlockList {
    fn blocked<'a>(&'a self, owner: &'a Actor, actor: &'a Actor) -> RelFuture<'a, bool> {
        Box::pin(async move {
            self.store
                .get(owner, actor)
                .await
                .map(|b| b.is_some())
                .map_err(|e| RelError(e.to_string()))
        })
    }

    fn owners_blocking<'a>(
        &'a self,
        actor: &'a Actor,
        owners: &'a [Actor],
    ) -> RelFuture<'a, Vec<Actor>> {
        Box::pin(async move {
            let found = self
                .store
                .owners_blocking(actor, owners)
                .await
                .map_err(|e| RelError(e.to_string()))?;
            Ok(owners
                .iter()
                .filter(|o| found.iter().any(|f| *f == o.to_string()))
                .cloned()
                .collect())
        })
    }
}

/// `row`'s wire form (`block.json`). A block keeps no extension data, so
/// its `metadata` is always empty.
fn to_wire(row: &StoredBlock) -> Result<Block, BlockError> {
    let bad = |what: &str| DbError::Decode(format!("block {}: bad {what}", row.key));
    Ok(Block {
        user: Actor::parse_canonical(&row.blocked).map_err(|_| bad("blocked"))?,
        created_at: timefmt::parse_timestamp(&row.created_at).ok_or_else(|| bad("created_at"))?,
        metadata: Vec::new(),
    })
}
