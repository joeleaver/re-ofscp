//! A guest upgrade's share of the DM rows (§4.8.1, §6.9 *Guest accounts*;
//! docs/decisions/0032): the recorded pairs and the conversation entries
//! that name the guest, as owner or as peer.
//!
//! A conversation's `dmId` is derived from its two participants, so
//! re-keying an actor re-derives it: each row is written anew under the
//! target's `dmId` and the guest's is deleted.
//!
//! - A row that would pair the target with itself (the guest's
//!   conversation with its own target) is dropped.
//! - Where the target already holds an entry for the same conversation
//!   (a merge), the target's stands, keeping its pointer and preview,
//!   with the stronger of the two consent states (`declined` over
//!   `accepted` over `request`, §6.9), and the guest's is deleted.
//! - The messages of a conversation stay in the DM log of its old `dmId`
//!   until that log is re-keyed too (a later step), so a moved entry drops
//!   its record of the last message received: it would name a message the
//!   new `dmId`'s log does not hold.

use futures_util::future::BoxFuture;
use ofscp_core::{Actor, DmId};

use super::store::{Entry, Written};
use crate::db::DbError;
use crate::upgrade::rekey::{BATCH, Rekey, RekeyStep};

/// The DM rows' step.
pub struct DmRows;

impl RekeyStep for DmRows {
    fn tables(&self) -> &'static [&'static str] {
        &["DmPair", "DmEntry"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            pairs(r).await?;
            entries(r).await
        })
    }
}

/// `actor` with the guest replaced by the target.
fn renamed(r: &Rekey<'_>, actor: &Actor) -> Actor {
    if *actor == r.guest {
        r.target.clone()
    } else {
        actor.clone()
    }
}

fn parse(s: &str) -> Result<Actor, DbError> {
    Actor::parse_canonical(s).map_err(|_| DbError::Decode(format!("dm row: bad actor {s:?}")))
}

/// Move every pair naming the guest.
async fn pairs(r: &Rekey<'_>) -> Result<(), DbError> {
    let store = r.state.dms.store();
    let guest = r.from();
    loop {
        let batch = store.pairs_naming(&guest, BATCH).await?;
        if batch.is_empty() {
            return Ok(());
        }
        for (dm_id, a, b) in batch {
            let (a, b) = (renamed(r, &parse(&a)?), renamed(r, &parse(&b)?));
            if a != b {
                store.put_pair(&DmId::derive(&a, &b), &a, &b).await?;
            }
            store.delete_pair(&dm_id, &guest).await?;
        }
    }
}

/// Move every entry naming the guest, as owner or peer.
async fn entries(r: &Rekey<'_>) -> Result<(), DbError> {
    let store = r.state.dms.store();
    let guest = r.from();
    loop {
        let batch = store.entries_naming(&guest, BATCH).await?;
        if batch.is_empty() {
            return Ok(());
        }
        for old in batch {
            move_entry(r, &old).await?;
        }
    }
}

/// Move `old` (module docs), then delete it. A write lost to a concurrent
/// one leaves `old` in place, so the next batch reads it again.
async fn move_entry(r: &Rekey<'_>, old: &Entry) -> Result<(), DbError> {
    let store = r.state.dms.store();
    let owner = renamed(r, &old.owner);
    let peer = renamed(r, &old.peer);
    if owner == peer {
        return store.delete_entry(old).await;
    }
    let dm_id = DmId::derive(&owner, &peer);
    let written = match store.entry(&owner, &dm_id).await? {
        Some(mut kept) => {
            let consent = kept.consent.stronger(old.consent);
            if consent == kept.consent {
                Written::Done(Box::new(kept))
            } else {
                kept.consent = consent;
                kept.consent_at = kept.consent_at.max(old.consent_at);
                store.write(&kept).await?
            }
        }
        None => {
            let moved = Entry {
                owner,
                peer,
                received: if dm_id == old.dm_id {
                    old.received.clone()
                } else {
                    None
                },
                rev: String::new(),
                dm_id,
                ..old.clone()
            };
            // Kept even when it no longer lists (its consent still
            // decides the next DM, §6.9).
            store.write(&moved).await?
        }
    };
    match written {
        Written::Done(_) => store.delete_entry(old).await,
        Written::Lost => Ok(()),
    }
}
