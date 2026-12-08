//! Blocking (spec §6.8) and DM settings (§6.9; docs/decisions/0030),
//! security requirement 9.
//!
//! - [`store`]: the `Block` rows.
//! - [`prefs`]: DM settings and their `DmPreferences` rows.
//! - [`routes`]: `GET /api/me/blocks`, `PUT|DELETE
//!   /api/me/blocks/{userRef}`, `GET|PUT /api/me/dm-settings`.
//!
//! A local user may block any actor. Blocks are never federated: the
//! owner's provider holds what a block protects and is the only place it
//! can be enforced. What a block does elsewhere (privacy, notifications,
//! contact requests, and DMs once they exist) is read through the
//! [`crate::privacy::Blocks`] seam, which [`BlockList`] implements.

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
pub use prefs::DmSettings;
use store::{BlockStore, Created, StoredBlock};

/// Most actors one user may block: a new block past it is refused
/// (`409`). A guest merge carries every block of the guest over, even past
/// it (docs/decisions/0032, *Caps*): blocks are safety data the user
/// chose, so only new ones are refused while the account is over, and
/// listing reads them all.
pub const MAX_BLOCKS: usize = 10_000;
/// How often a block reads again when a concurrent unblock removed the
/// block it met, before answering `409`.
const ATTEMPTS: usize = 8;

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
    pairs: PairStore,
}

impl BlockList {
    /// Blocks kept in `store`; blocking deletes the pair's contact row in
    /// `pairs`.
    pub fn new(store: BlockStore, pairs: PairStore) -> Self {
        Self { store, pairs }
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
    /// The block is written first, then the pair's contact row is deleted:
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
                self.clear_pair(&existing, owner, actor).await?;
                return Ok((to_wire(&existing)?, false));
            }
            match self.store.create(owner, actor, now).await? {
                Created::Written(row) => {
                    // Counted after the create, this block included: of
                    // concurrent blocks over the limit each takes its own
                    // back, so blocking never exceeds the limit, and an
                    // owner a merge left past it is refused until under.
                    if self.store.list(owner, MAX_BLOCKS + 1).await?.len() > MAX_BLOCKS {
                        self.store.delete_exact(&row).await?;
                        return Err(BlockError::Limit);
                    }
                    self.clear_pair(&row, owner, actor).await?;
                    return Ok((to_wire(&row)?, true));
                }
                // Another request made the block first: read it.
                Created::Taken => {}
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
    pub async fn unblock(&self, owner: &Actor, actor: &Actor) -> Result<(), BlockError> {
        Ok(self.store.delete(owner, actor).await?)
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
