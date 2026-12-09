//! A guest upgrade's move of a direct conversation's log and of what is
//! keyed by its `dmId` (§4.8.1, §7.4, §7.7; docs/decisions/0036,
//! *Guests*). The log itself moves in `messages::relog`; this re-keys the
//! read markers and refreshes the conversation entries' record of the
//! last message received, whose positions the move handed out afresh.
//!
//! **Read markers** of the old `dmId` (the guest's, moved to the target
//! by `steps_personal`, and the counterparty's) are re-keyed to the new
//! one. Where an owner then holds two (the target, or a third party who
//! talked with both the guest and the target), the further-forward one in
//! the merged timeline is kept (§4.8.1, lost-conn/ofscp#68), as for
//! channel markers; every marker of the new `dmId` takes its message's
//! new creation ordinal and counts its owner's own messages afresh. An
//! owner whose marker changed is told with `read.updated` (§7.7), as a
//! merge's channel markers are.
//!
//! **Late writes.** The old log is never opened again (`relog.rs`); a row
//! that still lands under the old `dmId` is moved by a later pass of the
//! upgrade's registry (the fence's or the watch's, decision 0032). The
//! conversation records naming the guest may be gone by then, so every
//! pass also looks for logs left under the `dmId` the guest had with each
//! of the target's counterparties, by its entries and its pairs
//! ([`leftovers`]). Merging such a row rebuilds the target's log once
//! more, so its cursors change generation again (`messages::relog`).

use std::collections::BTreeMap;

use ofscp_core::{Actor, DmId};
use serde::Deserialize;

use crate::db::lookup::lookup;
use crate::db::{DbError, Ql};
use crate::messages::Relogged;
use crate::messages::numbering::InlineBudget;
use crate::messages::ordinals::CountError;
use crate::upgrade::rekey::Rekey;

/// Where a conversation of the guest goes.
pub enum Fate<'a> {
    /// It became one with oneself (the guest's with its own target):
    /// dropped (§4.8.1).
    Dropped,
    /// To the target's conversation `.0` with the counterparty `.1`.
    Moved(&'a DmId, &'a Actor),
}

/// Move the log of conversation `old` (module docs).
pub async fn move_conversation(r: &Rekey<'_>, old: &DmId, fate: Fate<'_>) -> Result<(), DbError> {
    let messages = &r.state.messages;
    let Fate::Moved(new, other) = fate else {
        return messages.drop_log(old.as_str()).await;
    };
    if messages.relog(old.as_str(), new.as_str()).await? == Relogged::Settling {
        markers(r, old, new).await?;
        refresh_entries(r, new, other).await?;
        messages.relogged(old.as_str()).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct LogKey {
    channel_id: String,
}

/// Every conversation the guest had with one of the target's
/// counterparties, or with the target itself, whose old log is still
/// stored: moved (or dropped) again, so a row that landed there late
/// follows (module docs).
///
/// The counterparties are read from the target's pairs as well as its
/// entries. The pairs step re-keys each of the guest's pairs to the
/// target as it moves its log, and a send records its conversation's pair
/// before it writes to the log (`send.rs`), so every conversation
/// the guest had is among them, including one that left the target no
/// entry (one whose entry was deleted, or never written for it).
pub async fn leftovers(r: &Rekey<'_>) -> Result<(), DbError> {
    let mut peers: BTreeMap<String, Actor> = BTreeMap::new();
    for e in r.state.dms.store().entries(&r.target).await? {
        peers.insert(e.peer.to_string(), e.peer);
    }
    let target = r.target.to_string();
    for (_, a, b) in r.state.dms.store().pairs_of(&r.target).await? {
        let peer = if a == target { b } else { a };
        if let Ok(actor) = Actor::parse_canonical(&peer) {
            peers.insert(peer, actor);
        }
    }
    let mut olds: BTreeMap<String, Option<(DmId, Actor)>> = BTreeMap::new();
    olds.insert(DmId::derive(&r.guest, &r.target).to_string(), None);
    for peer in peers.into_values() {
        if peer != r.guest && peer != r.target {
            let new = DmId::derive(&r.target, &peer);
            olds.insert(DmId::derive(&r.guest, &peer).to_string(), Some((new, peer)));
        }
    }
    let keys: Vec<String> = olds.keys().cloned().collect();
    let found: Vec<LogKey> = lookup(r.db(), "ChannelLog.filter(", ".channel_id == ", &keys).await?;
    for log in found {
        let Some(new) = olds.get(&log.channel_id) else {
            continue;
        };
        let old = DmId::parse(&log.channel_id)
            .map_err(|_| DbError::Decode(format!("dm log key {:?}", log.channel_id)))?;
        let fate = match new {
            Some((new, other)) => Fate::Moved(new, other),
            None => Fate::Dropped,
        };
        move_conversation(r, &old, fate).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
struct MarkerRow {
    key: String,
    owner: String,
    scope_id: String,
    message_id: String,
    n: i64,
    own: i64,
}

/// A marker as the merged log places it.
struct Placed {
    row: MarkerRow,
    /// Its message's creation ordinal in the merged log; its stored one if
    /// the log does not hold its message.
    n: i64,
}

/// Re-key the read markers of `old` to `new` (module docs).
async fn markers(r: &Rekey<'_>, old: &DmId, new: &DmId) -> Result<(), DbError> {
    let db = r.db();
    let mut by_owner: BTreeMap<String, Vec<Placed>> = BTreeMap::new();
    for scope in [old, new] {
        let q = Ql::new("ReadMarker.filter(.scope_id == ")
            .str(scope.as_str())
            .raw(")");
        for row in db.fetch::<MarkerRow>(&q).await? {
            let row = row.data;
            let held = r
                .state
                .messages
                .store()
                .message(new.as_str(), &row.message_id)
                .await?;
            let n = held.and_then(|m| m.n).unwrap_or(row.n);
            by_owner
                .entry(row.owner.clone())
                .or_default()
                .push(Placed { row, n });
        }
    }
    let mut told = Vec::new();
    for (owner, mut placed) in by_owner {
        // The further forward; on a tie, the one already under `new`.
        placed.sort_by_key(|p| (p.n, p.row.scope_id == new.as_str()));
        let Some(keep) = placed.pop() else {
            continue;
        };
        let own = own_at(r, new, &owner, keep.n).await?;
        let key = format!("{owner} {}", new.as_str());
        let changed =
            keep.row.scope_id != new.as_str() || keep.row.n != keep.n || keep.row.own != own;
        // The owner's marker under `new`, if any, takes the kept one's
        // place, guarded on what was read: an owner who moved it meanwhile
        // has it compared again on the next pass.
        let target = placed
            .iter()
            .find(|p| p.row.scope_id == new.as_str())
            .or_else(|| (keep.row.scope_id == new.as_str()).then_some(&keep));
        let write = match target {
            Some(t) => Ql::new("ReadMarker.filter(.key == ")
                .str(&key)
                .raw(" && .n == ")
                .int(t.row.n)
                .raw(").update({ message_id: ")
                .str(&keep.row.message_id)
                .raw(", n: ")
                .int(keep.n)
                .raw(", own: ")
                .int(own)
                .raw(" })"),
            None => Ql::new("ReadMarker.filter(.key == ")
                .str(&keep.row.key)
                .raw(").update({ key: ")
                .names(&owner)
                .str(&key)
                .raw(", scope_id: ")
                .str(new.as_str())
                .raw(", n: ")
                .int(keep.n)
                .raw(", own: ")
                .int(own)
                .raw(" })"),
        };
        if changed && db.write_one_object(&write).await?.into_objects().is_empty() {
            return Err(DbError::Contended(format!(
                "read marker {key}: moved while its conversation was re-keyed"
            )));
        }
        // Whatever is left under `old` goes (a marker renamed above no
        // longer has its old key).
        for p in placed.iter().chain([&keep]) {
            if p.row.scope_id == old.as_str() {
                let q = Ql::new("ReadMarker.filter(.key == ")
                    .str(&p.row.key)
                    .raw(").delete()");
                db.write_one_object(&q).await?;
            }
        }
        if changed && let Ok(actor) = Actor::parse_canonical(&owner) {
            told.push(actor);
        }
    }
    for actor in told {
        if let Err(e) = r
            .state
            .read_markers
            .announce(&actor, &[new.to_string()])
            .await
        {
            // The markers are stored; only the announcement is lost.
            tracing::warn!(error = %e, "announcing a re-keyed DM read marker failed");
        }
    }
    Ok(())
}

/// How many of `owner`'s messages in `new` are at or before ordinal `n`.
async fn own_at(r: &Rekey<'_>, new: &DmId, owner: &str, n: i64) -> Result<i64, DbError> {
    let messages = &r.state.messages;
    let budget = InlineBudget::new();
    let own = match messages.own_at(new.as_str(), owner, n, &budget).await {
        Ok(own) => own,
        Err(CountError::Db(e)) => return Err(e),
        Err(CountError::Numbering(channel)) => {
            messages.number(&channel).await?;
            messages
                .own_at(new.as_str(), owner, n, &budget)
                .await
                .map_err(|e| DbError::Contended(e.to_string()))?
        }
    };
    Ok(own.unwrap_or(0))
}

/// Each participant's entry for `new` (the target's and the
/// counterparty's, where they have one): its record of the last message
/// received takes that message's position in the merged log.
async fn refresh_entries(r: &Rekey<'_>, new: &DmId, other: &Actor) -> Result<(), DbError> {
    let store = r.state.dms.store();
    for owner in [&r.target, other] {
        let Some(mut e) = store.entry(owner, new).await? else {
            continue;
        };
        let Some((id, _)) = &e.received else {
            continue;
        };
        let held = r
            .state
            .messages
            .store()
            .message(new.as_str(), id.as_str())
            .await?;
        if let Some(m) = held
            && m.seq != e.received_seq
        {
            e.received_seq = m.seq;
            // A write lost to a concurrent one is a newer delivery's.
            store.write(&e).await?;
        }
    }
    Ok(())
}
