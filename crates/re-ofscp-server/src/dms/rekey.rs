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
//! - A `declined` a merge decides (the stronger of two states, where it
//!   changes the target's, or the guest's decline moved beside the
//!   target's contacts) is timed at the merge; one the target already
//!   held keeps its time, so no contact accepted before it overturns it
//!   (`Dms::settle_contact`, §6.9: `declined` wins in a merge).
//! - The messages of a conversation stay in the DM log of its old `dmId`
//!   until that log is re-keyed too (a later step), so a moved entry drops
//!   its record of the last message received: it would name a message the
//!   new `dmId`'s log does not hold.

use futures_util::future::BoxFuture;
use ofscp_core::{Actor, DmId};

use super::store::{Consent, Entry, Written};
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
    let now = r.state.dms.now_micros();
    let written = match store.entry(&owner, &dm_id).await? {
        Some(mut kept) => {
            let consent = kept.consent.stronger(old.consent);
            if consent == kept.consent {
                // Unchanged by the merge, a target-side `declined` too:
                // it keeps the time it was decided.
                Written::Done(Box::new(kept))
            } else if consent == Consent::Declined {
                // The merge decided it: timed now, so a contact either
                // account held before cannot overturn it
                // (`Dms::settle_contact`).
                kept.consent = consent;
                kept.consent_at = kept.consent_at.max(now);
                store.write(&kept).await?
            } else {
                kept.consent = consent;
                kept.consent_at = kept.consent_at.max(old.consent_at);
                store.write(&kept).await?
            }
        }
        None => {
            // In a merge, the target's contacts now stand beside the
            // guest's decline: the decline wins (§6.9), timed now so that
            // none of them overturns it.
            let consent_at = if r.merging() && old.consent == Consent::Declined {
                old.consent_at.max(now)
            } else {
                old.consent_at
            };
            let moved = Entry {
                owner,
                consent_at,
                peer,
                received: if dm_id == old.dm_id {
                    old.received.clone()
                } else {
                    None
                },
                received_seq: if dm_id == old.dm_id {
                    old.received_seq
                } else {
                    0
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
