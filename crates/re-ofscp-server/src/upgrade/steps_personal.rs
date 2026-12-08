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

/// `ReadMarker`: the target's marker of a scope wins. In a merge, each of
/// the target's markers then counts the reader's own messages afresh
/// (`own`, docs/decisions/0022), since the guest's messages are the
/// target's now; this runs after the messages step. A claim's markers
/// count the same messages as before.
pub struct ReadMarkers;

impl RekeyStep for ReadMarkers {
    fn tables(&self) -> &'static [&'static str] {
        &["ReadMarker"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            move_keyed(r.db(), &MARKERS, &r.from(), &r.to()).await?;
            if r.merging() {
                recount_markers(r).await?;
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

/// Set `own` afresh on every marker of the target.
async fn recount_markers(r: &Rekey<'_>) -> Result<(), DbError> {
    let to = r.to();
    let q = Ql::new("ReadMarker.filter(.owner == ").str(&to).raw(")");
    let messages = &r.state.messages;
    for row in r.db().fetch::<MarkerRow>(&q).await? {
        let m = row.data;
        let budget = InlineBudget::new();
        let point = match messages
            .mark_point(&m.scope_id, &m.message_id, &to, &budget)
            .await
        {
            Ok(p) => p,
            Err(CountError::Db(e)) => return Err(e),
            Err(CountError::Numbering(channel)) => {
                // Too long to number within the budget: number it now.
                messages.number(&channel).await?;
                messages
                    .mark_point(&m.scope_id, &m.message_id, &to, &budget)
                    .await
                    .map_err(|e| DbError::Contended(e.to_string()))?
            }
        };
        // No such message or channel any more: the marker is left for the
        // purge that removes it.
        let Some(point) = point.filter(|p| p.own != m.own) else {
            continue;
        };
        // Guarded on the position as read: an advance meanwhile wrote its
        // own count.
        let q = Ql::new("ReadMarker.filter(.key == ")
            .str(&m.key)
            .raw(" && .n == ")
            .int(m.n)
            .raw(").update({ own: ")
            .int(point.own)
            .raw(" })");
        r.db().write_one_object(&q).await?;
    }
    Ok(())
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
