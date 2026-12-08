//! Blocking and DM preferences (docs/decisions/0030): this provider's
//! extensions for security requirement 9, proposed upstream.
//!
//! - [`store`]: the `Block` rows.
//! - [`prefs`]: DM preferences and their `DmPreferences` rows.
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

use ofscp_core::wire::{MetadataObject, Timestamp};
use re_ofscp_types::Actor;
use serde::Serialize;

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

/// One block, as `GET /api/me/blocks` lists it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Block {
    /// The blocked actor.
    pub user: Actor,
    /// When the block was made.
    pub created_at: Timestamp,
}

/// `GET /api/me/blocks`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BlocksResponse {
    /// Newest first.
    pub blocks: Vec<Block>,
    /// Always empty (§5.4).
    pub metadata: Vec<MetadataObject>,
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
                self.pairs.delete(owner, actor).await?;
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
                    self.pairs.delete(owner, actor).await?;
                    return Ok((to_wire(&row)?, true));
                }
                // Another request made the block first: read it.
                Created::Taken => {}
            }
        }
        Err(BlockError::Contended)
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

/// `row`'s wire form.
fn to_wire(row: &StoredBlock) -> Result<Block, BlockError> {
    let bad = |what: &str| DbError::Decode(format!("block {}: bad {what}", row.key));
    Ok(Block {
        user: Actor::parse_canonical(&row.blocked).map_err(|_| bad("blocked"))?,
        created_at: timefmt::parse_timestamp(&row.created_at).ok_or_else(|| bad("created_at"))?,
    })
}
