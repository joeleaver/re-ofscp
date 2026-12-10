//! Re-keying the guest's own lists (§4.8.1): read markers, follows, group
//! pointers and push subscriptions.

use std::collections::BTreeSet;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use serde::Deserialize;

use super::rekey::{BATCH, Keyed, Rekey, RekeyStep, move_keyed, owner_prefix};
use crate::db::{DbError, Ql};
use crate::follows::MAX_FOLLOWS_PER_ACTOR;
use crate::follows::store::slot_key;
use crate::messages::numbering::InlineBudget;
use crate::messages::ordinals::CountError;
use crate::push::store::SubscriptionStore;

const MARKERS: Keyed = Keyed {
    list: "ReadMarker.filter(.owner == ",
    by_key: "ReadMarker.filter(.key == ",
    set_actor: "owner: ",
    and_actor: " && .owner == ",
    rekey: owner_prefix,
};

/// `ReadMarker`. A claim renames the guest's markers. In a merge a marker
/// is the exception to "the target's record wins" (§4.8.1, as amended by
/// lost-conn/ofscp#68): where the guest and the target both hold one for a
/// scope, the further-forward one in the scope's timeline order is kept,
/// so a merge never marks messages unread again. Positions are compared by
/// the creation ordinal each marker stored (`n`), which stays meaningful
/// whether or not its message is still held (docs/decisions/0032, *Read
/// markers*).
///
/// Each of the target's markers then counts the reader's own messages
/// afresh (`own`, docs/decisions/0022), since the guest's messages are the
/// target's now; this runs after the messages step. Every scope whose
/// marker or count changed is announced to the target's connections with
/// `read.updated` (§7.7).
pub struct ReadMarkers;

impl RekeyStep for ReadMarkers {
    fn tables(&self) -> &'static [&'static str] {
        &["ReadMarker"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            if !r.merging() {
                return move_keyed(r.db(), &MARKERS, &r.from(), &r.to())
                    .await
                    .map(drop);
            }
            let mut changed = merge_markers(r).await?;
            changed.extend(recount_markers(r).await?);
            changed.sort_unstable();
            changed.dedup();
            if !changed.is_empty()
                && let Err(e) = r.state.read_markers.announce(&r.target, &changed).await
            {
                // The markers are stored; only the announcement is lost.
                tracing::warn!(error = %e, "announcing merged read markers failed");
            }
            Ok(())
        })
    }
}

#[derive(Deserialize)]
struct MarkerRow {
    key: String,
    scope_id: String,
    message_id: String,
    n: i64,
    own: i64,
}

/// How often one clashing marker is compared again when the target's own
/// marker keeps moving under the merge.
const CLASH_ATTEMPTS: usize = 5;

/// Move the guest's markers to the target, keeping the further-forward one
/// of a clashing pair. Returns the scopes where the target's marker moved.
async fn merge_markers(r: &Rekey<'_>) -> Result<Vec<String>, DbError> {
    let (from, to) = (r.from(), r.to());
    let read = Ql::new("ReadMarker.filter(.owner == ")
        .str(&from)
        .raw(").limit(")
        .uint(BATCH)
        .raw(")");
    let mut changed = Vec::new();
    loop {
        let rows = r.db().fetch::<MarkerRow>(&read).await?;
        if rows.is_empty() {
            return Ok(changed);
        }
        for row in rows {
            let g = row.data;
            let mine = || {
                Ql::new("ReadMarker.filter(.key == ")
                    .str(&g.key)
                    .raw(" && .owner == ")
                    .str(&from)
            };
            let Some(new_key) = owner_prefix(&g.key, &from, &to) else {
                r.db().write_one_object(&mine().raw(").delete()")).await?;
                continue;
            };
            let rename = mine()
                .raw(").update({ key: ")
                .str(&new_key)
                .raw(", owner: ")
                .str(&to)
                .raw(" })");
            match r.db().write_one_object(&rename).await {
                Ok(_) => changed.push(g.scope_id.clone()),
                Err(DbError::Conflict(_)) => {
                    if keep_further(r, &new_key, &g).await? {
                        changed.push(g.scope_id.clone());
                    }
                    r.db().write_one_object(&mine().raw(").delete()")).await?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// The target holds the marker `key` for the scope of the guest's marker
/// `g`: move it up to `g` if `g` is further forward, stamping when it
/// moved as an advance does. Returns whether the
/// target is to be told its marker moved. Its `own` is the guest's for
/// now; [`recount_markers`] counts it afresh.
///
/// A run that crashed after moving the target's marker and before
/// deleting the guest's finds the two at the same message: that also
/// counts as moved, so the rerun still sends `read.updated`. (Where the
/// two were at the same message before the merge, the target is told its
/// unchanged marker again, which is harmless.)
async fn keep_further(r: &Rekey<'_>, key: &str, g: &MarkerRow) -> Result<bool, DbError> {
    let theirs = Ql::new("ReadMarker.filter(.key == ").str(key).raw(")");
    for _ in 0..CLASH_ATTEMPTS {
        let Some(t) = r.db().fetch::<MarkerRow>(&theirs).await?.into_iter().next() else {
            // Purged meanwhile with its channel: the guest's goes too.
            return Ok(false);
        };
        if t.data.n == g.n && t.data.message_id == g.message_id {
            return Ok(true);
        }
        if t.data.n >= g.n {
            return Ok(false);
        }
        // Guarded on the position as read: the target advancing meanwhile
        // is compared again.
        let q = Ql::new("ReadMarker.filter(.key == ")
            .str(key)
            .raw(" && .n == ")
            .int(t.data.n)
            .raw(").update({ message_id: ")
            .str(&g.message_id)
            .raw(", n: ")
            .int(g.n)
            .raw(", own: ")
            .int(g.own)
            .raw(", updated_at: ")
            .unix_seconds(r.state.verifier.now())
            .raw(" })");
        match r.db().write_one_object(&q).await {
            Ok(w) => {
                if !w.into_objects().is_empty() {
                    return Ok(true);
                }
            }
            Err(DbError::Contended(_)) => {}
            Err(e) => return Err(e),
        }
    }
    Err(DbError::Contended(format!(
        "read marker {key}: still moving after {CLASH_ATTEMPTS} attempts"
    )))
}

/// Set `own` afresh on every marker of the target, from the position each
/// stored. Returns the scopes whose count changed.
async fn recount_markers(r: &Rekey<'_>) -> Result<Vec<String>, DbError> {
    let to = r.to();
    let q = Ql::new("ReadMarker.filter(.owner == ").str(&to).raw(")");
    let messages = &r.state.messages;
    let mut changed = Vec::new();
    for row in r.db().fetch::<MarkerRow>(&q).await? {
        let m = row.data;
        let budget = InlineBudget::new();
        let own = match messages.own_at(&m.scope_id, &to, m.n, &budget).await {
            Ok(own) => own,
            Err(CountError::Db(e)) => return Err(e),
            Err(CountError::Numbering(channel)) => {
                // Too long to number within the budget: number it now.
                messages.number(&channel).await?;
                messages
                    .own_at(&m.scope_id, &to, m.n, &budget)
                    .await
                    .map_err(|e| DbError::Contended(e.to_string()))?
            }
        };
        // The channel is being deleted: the marker goes with it.
        let Some(own) = own.filter(|own| *own != m.own) else {
            continue;
        };
        // Guarded on the position as read: an advance meanwhile wrote its
        // own count.
        let q = Ql::new("ReadMarker.filter(.key == ")
            .str(&m.key)
            .raw(" && .n == ")
            .int(m.n)
            .raw(").update({ own: ")
            .int(own)
            .raw(" })");
        if !r.db().write_one_object(&q).await?.into_objects().is_empty() {
            changed.push(m.scope_id);
        }
    }
    Ok(changed)
}

/// `Follow`: a channel the target already follows keeps the target's
/// follow. The others take free slots of the target's; a follow beyond
/// [`MAX_FOLLOWS_PER_ACTOR`] is dropped, as no slot is left for it
/// (docs/decisions/0032, *Caps*).
pub struct Follows;

impl RekeyStep for Follows {
    fn tables(&self) -> &'static [&'static str] {
        &["Follow"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(follows(r))
    }
}

#[derive(Deserialize)]
struct FollowRow {
    key: String,
    channel: String,
}

#[derive(Deserialize)]
struct SlotRow {
    #[serde(default)]
    slot: Option<String>,
}

/// The slots `owner` holds.
async fn taken_slots(r: &Rekey<'_>, owner: &str) -> Result<BTreeSet<String>, DbError> {
    let q = Ql::new("Follow.filter(.owner == ").str(owner).raw(")");
    Ok(r.db()
        .fetch::<SlotRow>(&q)
        .await?
        .into_iter()
        .filter_map(|s| s.data.slot)
        .collect())
}

async fn follows(r: &Rekey<'_>) -> Result<(), DbError> {
    let (from, to) = (r.from(), r.to());
    let read = Ql::new("Follow.filter(.owner == ")
        .str(&from)
        .raw(").limit(")
        .uint(BATCH)
        .raw(")");
    loop {
        let rows = r.db().fetch::<FollowRow>(&read).await?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut taken = taken_slots(r, &to).await?;
        for row in rows {
            let f = row.data;
            let one = || {
                Ql::new("Follow.filter(.key == ")
                    .str(&f.key)
                    .raw(" && .owner == ")
                    .str(&from)
            };
            let new_key = format!("{to} {}", f.channel);
            let mut placed = false;
            for i in 0..MAX_FOLLOWS_PER_ACTOR {
                let slot = slot_key(&r.target, i);
                if taken.contains(&slot) {
                    continue;
                }
                let q = one()
                    .raw(").update({ key: ")
                    .str(&new_key)
                    .raw(", slot: ")
                    .str(&slot)
                    .raw(", owner: ")
                    .str(&to)
                    .raw(" })");
                match r.db().write_one_object(&q).await {
                    Ok(_) => {
                        taken.insert(slot);
                        placed = true;
                        break;
                    }
                    Err(DbError::Conflict(_)) => {
                        let mine = Ql::new("Follow.filter(.key == ").str(&new_key).raw(")");
                        if !r.db().fetch::<FollowRow>(&mine).await?.is_empty() {
                            // The target follows this channel: its follow wins.
                            break;
                        }
                        // The slot was taken meanwhile: try the next one.
                        taken.insert(slot);
                    }
                    Err(e) => return Err(e),
                }
            }
            if !placed {
                r.db().write_one_object(&one().raw(").delete()")).await?;
            }
        }
    }
}

const POINTERS: Keyed = Keyed {
    list: "GroupPointer.filter(.owner == ",
    by_key: "GroupPointer.filter(.key == ",
    set_actor: "owner: ",
    and_actor: " && .owner == ",
    rekey: owner_prefix,
};

/// `GroupPointer`: the target's pointer to a group wins. The pointer cap
/// does not apply (§7.3: a merge moves the guest's pointers even past it).
pub struct GroupPointers;

impl RekeyStep for GroupPointers {
    fn tables(&self) -> &'static [&'static str] {
        &["GroupPointer"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            move_keyed(r.db(), &POINTERS, &r.from(), &r.to())
                .await
                .map(drop)
        })
    }
}

/// `PushSubscription`: the subscriptions stay with the re-bound device key
/// and move to the target, keeping their registration times; the target's
/// least recently registered beyond the bound are dropped (§10.3).
pub struct PushSubscriptions;

impl RekeyStep for PushSubscriptions {
    fn tables(&self) -> &'static [&'static str] {
        &["PushSubscription"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            // Web Push's own store when it is on, so its per-user turns
            // cover this too; subscriptions stored while it was on move all
            // the same when it is off.
            let store = match &r.state.push {
                Some(push) => push.subscriptions().clone(),
                None => Arc::new(SubscriptionStore::new(r.state.db.clone())),
            };
            store.move_owner(&r.guest, &r.target).await
        })
    }
}
