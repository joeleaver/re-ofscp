//! Re-keying blocks and their counts (§4.8.1; docs/decisions/0030, 0032
//! and 0038): `Block` and `BlockCount`.
//!
//! A block between the guest and the target would be the target's of
//! itself, so it is dropped; a block the target already holds keeps the
//! target's and drops the guest's. Blocks are never dropped for the cap:
//! they are safety data the user chose. Every block moves, even past
//! [`crate::blocks::MAX_BLOCKS`]; the limit then only refuses new blocks
//! until the account is under it again, and listing reads them all
//! (decision 0032, *Caps*).
//!
//! Counts follow the rows on their safe side, as everywhere (decision
//! 0038): the target's count is made first and raised by a batch's blocks
//! before they move in, then lowered by those that did not; an owner whose
//! row is dropped has its count made before and lowered after. A dropped
//! row is first marked as being unblocked, so that a concurrent unblock
//! and the drop give the place back once between them, and a row an
//! unblock has marked is only deleted, never moved: that unblock gives its
//! place back. The guest's own count is deleted last, its blocks all gone.

use std::collections::HashSet;

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;

use super::rekey::{BATCH, Rekey, RekeyStep};
use crate::blocks::count::BlockCounts;
use crate::blocks::store::{BlockStore, StoredBlock, UNBLOCKING};
use crate::contacts::store::PairStore;
use crate::db::{DbError, Rekeyed};

/// `Block` and `BlockCount`: the guest's own blocks become the target's,
/// and every block of the guest becomes a block of the target, so merging
/// never lifts a block. A block between the guest and the target is
/// dropped; none is dropped for [`crate::blocks::MAX_BLOCKS`].
pub struct Blocks;

impl RekeyStep for Blocks {
    fn tables(&self) -> &'static [&'static str] {
        &["Block", "BlockCount"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let store = BlockStore::new(r.state.db.clone());
            let s = Steps {
                counts: BlockCounts::new(r.state.db.clone(), store.clone()),
                pairs: PairStore::new(r.state.db.clone()),
                store,
            };
            s.counts.ensure(&r.target).await?;
            s.own_blocks(r).await?;
            s.blocks_of_guest(r).await?;
            s.counts.forget(&r.guest).await
        })
    }
}

struct Steps {
    store: BlockStore,
    counts: BlockCounts,
    pairs: PairStore,
}

/// Whether an unblock has marked `b`: it is to be deleted, and that unblock
/// gives its place back.
fn gone(b: &StoredBlock) -> bool {
    b.rev.starts_with(UNBLOCKING)
}

fn as_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Steps {
    /// The guest's own blocks (`owner`).
    async fn own_blocks(&self, r: &Rekey<'_>) -> Result<(), DbError> {
        let to = r.to();
        loop {
            let rows = self.store.list(&r.guest, BATCH as usize).await?;
            if rows.is_empty() {
                return Ok(());
            }
            let coming = rows.iter().filter(|b| !gone(b) && b.blocked != to).count();
            self.counts.add(&r.target, as_i64(coming)).await?;
            let mut moved = 0;
            for b in rows {
                if gone(&b) || b.blocked == to {
                    self.store.delete_exact(&b).await?;
                    continue;
                }
                match self.store.rekey(&b, &to, &b.blocked).await? {
                    Rekeyed::Moved(m) => {
                        moved += 1;
                        unpair(&self.pairs, &r.target, &m.blocked).await?;
                    }
                    Rekeyed::Taken => self.store.delete_exact(&b).await?,
                    Rekeyed::Changed => {}
                }
            }
            self.counts
                .add(&r.target, as_i64(moved) - as_i64(coming))
                .await?;
        }
    }

    /// Every block of the guest (`blocked`), whoever made it. Re-keyed, it
    /// stays its owner's, so only a dropped one moves a count.
    async fn blocks_of_guest(&self, r: &Rekey<'_>) -> Result<(), DbError> {
        let to = r.to();
        let mut counted: HashSet<String> = HashSet::new();
        loop {
            let rows = self.store.blocking(&r.guest, BATCH as usize).await?;
            if rows.is_empty() {
                return Ok(());
            }
            for b in rows {
                let owner = Actor::parse_canonical(&b.owner)
                    .map_err(|_| DbError::Decode(format!("block {}: bad owner", b.key)))?;
                if counted.insert(b.owner.clone()) {
                    self.counts.ensure(&owner).await?;
                }
                if gone(&b) {
                    self.store.delete_exact(&b).await?;
                    continue;
                }
                if b.owner == to {
                    self.drop_block(&owner, &b, r.state.verifier.now()).await?;
                    continue;
                }
                match self.store.rekey(&b, &b.owner, &to).await? {
                    Rekeyed::Moved(m) => unpair(&self.pairs, &r.target, &m.owner).await?,
                    Rekeyed::Taken => self.drop_block(&owner, &b, r.state.verifier.now()).await?,
                    Rekeyed::Changed => {}
                }
            }
        }
    }

    /// Drop `b`, `owner`'s block (unmarked when read), giving its place
    /// back if this drop's mark won (a concurrent unblock whose mark won
    /// gives it back itself, and the next read deletes the row).
    async fn drop_block(&self, owner: &Actor, b: &StoredBlock, now: i64) -> Result<(), DbError> {
        if let Some(marked) = self.store.mark_unblocking(b, now).await? {
            self.store.delete_exact(&marked).await?;
            self.counts.release(owner).await?;
        }
        Ok(())
    }
}

/// Delete the contact row of `target` and `other`, as blocking does: a
/// block written first, then the row deleted (decision 0030).
async fn unpair(pairs: &PairStore, target: &Actor, other: &str) -> Result<(), DbError> {
    match Actor::parse_canonical(other) {
        Ok(other) => pairs.delete(target, &other).await,
        // No pair names an actor that does not parse.
        Err(_) => Ok(()),
    }
}
