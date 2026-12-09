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
//! - A conversation's log moves with it, before the row that names its
//!   old `dmId` is deleted (`relog.rs`, `messages::relog`), so a crash
//!   never loses track of a log still to move. A moved entry keeps its
//!   record of the last message received, at that message's position in
//!   the moved log; where the target's entry stands, it keeps the later
//!   of the two records.
//! - Logs left under an old `dmId` by writes that landed late are moved
//!   at the end of every pass ([`super::relog::leftovers`]), and so are
//!   the guest's messages such a write left there
//!   (`Messages::move_author`).

use futures_util::future::BoxFuture;
use ofscp_core::{Actor, DmId};

use super::relog::{Fate, leftovers, move_conversation};
use super::store::{Consent, Entry, Written};
use crate::db::DbError;
use crate::upgrade::rekey::{BATCH, Rekey, RekeyStep};

/// The DM rows' step, with the logs of the conversations they record.
/// The tables of a log (`Message`, `Reaction`, `MessageTally`,
/// `ChannelLog`, `UploadUse`) are listed by the steps that re-key their
/// actors; `TimelineEvent`, which names no actor, by none
/// (`upgrade::rekey`'s tests), though it moves here with its log.
pub struct DmRows;

impl RekeyStep for DmRows {
    fn tables(&self) -> &'static [&'static str] {
        &["DmPair", "DmEntry"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            pairs(r).await?;
            entries(r).await?;
            leftovers(r).await?;
            let messages = &r.state.messages;
            for channel in messages.channels_of_author(&r.guest).await? {
                messages.move_author(&channel, &r.guest, &r.target).await?;
            }
            Ok(())
        })
    }
}

/// Where the conversation of `a` and `b` (renamed) goes.
fn fate<'a>(r: &Rekey<'_>, new: &'a DmId, a: &'a Actor, b: &'a Actor) -> Fate<'a> {
    if a == b {
        Fate::Dropped
    } else if *a == r.target {
        Fate::Moved(new, b)
    } else {
        Fate::Moved(new, a)
    }
}

fn parse_dm(s: &str) -> Result<DmId, DbError> {
    DmId::parse(s).map_err(|_| DbError::Decode(format!("dm row: bad dmId {s:?}")))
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
            let new = DmId::derive(&a, &b);
            if a != b {
                store.put_pair(&new, &a, &b).await?;
            }
            move_conversation(r, &parse_dm(&dm_id)?, fate(r, &new, &a, &b)).await?;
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
    let dm_id = DmId::derive(&owner, &peer);
    move_conversation(r, &old.dm_id, fate(r, &dm_id, &owner, &peer)).await?;
    if owner == peer {
        return store.delete_entry(old).await;
    }
    let now = r.state.dms.now_micros();
    // The old record of the last message received, at its position in
    // the moved log (0, unknown, if the log no longer holds it).
    let received = match &old.received {
        Some((id, _)) => r
            .state
            .messages
            .store()
            .message(dm_id.as_str(), id.as_str())
            .await?
            .map_or(0, |m| m.seq),
        None => 0,
    };
    let written = match store.entry(&owner, &dm_id).await? {
        Some(mut kept) => {
            let mut changed = false;
            let consent = kept.consent.stronger(old.consent);
            // Unchanged by the merge, a target-side `declined` too keeps
            // the time it was decided.
            if consent != kept.consent {
                kept.consent_at = if consent == Consent::Declined {
                    // The merge decided it: timed now, so a contact either
                    // account held before cannot overturn it
                    // (`Dms::settle_contact`).
                    kept.consent_at.max(now)
                } else {
                    kept.consent_at.max(old.consent_at)
                };
                kept.consent = consent;
                changed = true;
            }
            if old.received.is_some() && received > kept.received_seq {
                kept.received = old.received.clone();
                kept.received_seq = received;
                kept.updated_at = kept.updated_at.max(old.updated_at);
                changed = true;
            }
            if changed {
                store.write(&kept).await?
            } else {
                Written::Done(Box::new(kept))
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
                received_seq: received,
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
