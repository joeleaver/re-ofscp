//! Re-keying the relations between users (§4.8.1; docs/decisions/0030 and
//! 0032): contact pairs and DM preferences. Blocks are `steps_blocks.rs`.
//!
//! A relation between the guest and the target would become one between
//! the target and itself, so it is dropped. Otherwise the target's record
//! wins (§4.8.1): a block the target already holds, or the target's own row
//! with the same user, keeps the target's and drops the guest's. Pending
//! and accepted are never combined, so a merge never makes a contact out
//! of a request.
//!
//! Two invariants of decision 0030 hold through the move: no contact row
//! survives between two users one of whom blocks the other (a moved block
//! deletes the pair's row, as blocking does, in `steps_blocks.rs`, and a
//! moved pair re-checks the blocks after it is written, as a contact
//! request does), and no user is left past [`MAX_CONTACTS`], past which
//! listing them fails (rows the move added beyond the cap are dropped,
//! pending contacts first, and logged).

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;

use super::rekey::{BATCH, Rekey, RekeyStep};
use crate::blocks::store::BlockStore;
use crate::contacts::MAX_CONTACTS;
use crate::contacts::store::{PairStore, StoredPair, state};
use crate::db::{DbError, Rekeyed};

/// How many of `moved` to drop when the target holds `held` rows of a kind
/// capped at `cap`: those past the cap, at most all of `moved`.
fn over_cap(held: usize, cap: usize, moved: usize) -> usize {
    held.saturating_sub(cap).min(moved)
}

/// `ContactPair`: the guest's rows become the target's, keeping their
/// state and direction. A row of the guest and the target is dropped, and
/// so is the guest's row with someone the target already has a row with
/// (pending or accepted, either way: the target's wins).
pub struct Contacts;

impl RekeyStep for Contacts {
    fn tables(&self) -> &'static [&'static str] {
        &["ContactPair"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(contacts(r))
    }
}

async fn contacts(r: &Rekey<'_>) -> Result<(), DbError> {
    let pairs = PairStore::new(r.state.db.clone());
    let blocks = BlockStore::new(r.state.db.clone());
    let (from, to) = (r.from(), r.to());
    loop {
        let rows = pairs.of(&r.guest, BATCH as usize).await?;
        if rows.is_empty() {
            return Ok(());
        }
        let mut moved = Vec::new();
        for p in rows {
            if p.other(&from) == Some(to.as_str()) {
                pairs.delete_exact(&p).await?;
                continue;
            }
            match pairs.rekey(&p, &from, &to).await? {
                Rekeyed::Moved(m) => {
                    // After the write, as a contact request re-checks: a
                    // block racing the move sees the row or is seen here.
                    if blocked_either_way(&blocks, &r.target, m.other(&to)).await? {
                        pairs.delete_exact(&m).await?;
                    } else {
                        moved.push(m);
                    }
                }
                Rekeyed::Taken => pairs.delete_exact(&p).await?,
                Rekeyed::Changed => {}
            }
        }
        trim_contacts(&pairs, &r.target, moved).await?;
    }
}

/// Whether `target` blocks `other` or `other` blocks `target`.
async fn blocked_either_way(
    blocks: &BlockStore,
    target: &Actor,
    other: Option<&str>,
) -> Result<bool, DbError> {
    let Some(Ok(other)) = other.map(Actor::parse_canonical) else {
        return Ok(false);
    };
    Ok(blocks.get(target, &other).await?.is_some() || blocks.get(&other, target).await?.is_some())
}

/// Drop the rows just `moved` to `target` that take it past
/// [`MAX_CONTACTS`]: pending requests before accepted contacts, the last
/// moved first.
async fn trim_contacts(
    pairs: &PairStore,
    target: &Actor,
    moved: Vec<StoredPair>,
) -> Result<(), DbError> {
    if moved.is_empty() {
        return Ok(());
    }
    let held = pairs.of(target, MAX_CONTACTS + 1).await?.len();
    let over = over_cap(held, MAX_CONTACTS, moved.len());
    for p in drop_order(moved).iter().take(over) {
        pairs.delete_exact(p).await?;
    }
    if over > 0 {
        tracing::warn!(target = %target, dropped = over,
            "a guest merge left the target past the contact limit: dropped the guest's extra rows");
    }
    Ok(())
}

/// `moved` in the order a trim drops them: pending before accepted, and
/// within each the last moved first.
fn drop_order(mut moved: Vec<StoredPair>) -> Vec<StoredPair> {
    moved.reverse();
    // Stable: the last-moved-first order holds within each state.
    moved.sort_by_key(|p| p.state != state::PENDING);
    moved
}

/// `DmPreferences`: a claim renames the guest's; a merge drops them, since
/// the target's own settings are not changed (§4.8.1).
pub struct DmPrefs;

impl RekeyStep for DmPrefs {
    fn tables(&self) -> &'static [&'static str] {
        &["DmPreferences"]
    }

    fn run<'a>(&'a self, r: &'a Rekey<'a>) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let settings = &r.state.dm_settings;
            if r.merging() {
                return settings.delete(&r.guest).await;
            }
            match settings.rename(&r.guest, &r.target).await? {
                // A claim's target is new; preferences of its own can only
                // be ones written for it since. Keep those.
                Rekeyed::Taken => settings.delete(&r.guest).await,
                Rekeyed::Moved(()) | Rekeyed::Changed => Ok(()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{StoredPair, drop_order, over_cap, state};

    #[test]
    fn only_rows_past_the_cap_are_dropped() {
        assert_eq!(over_cap(10, 10, 5), 0);
        assert_eq!(over_cap(12, 10, 5), 2);
        // Never more than the move added.
        assert_eq!(over_cap(30, 10, 5), 5);
    }

    fn pair(key: &str, st: &str) -> StoredPair {
        StoredPair {
            key: key.to_owned(),
            a: String::new(),
            b: String::new(),
            requester: String::new(),
            state: st.to_owned(),
            rev: String::new(),
            id: 0,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn a_trim_drops_requests_before_contacts_and_the_last_moved_first() {
        let moved = vec![
            pair("1", state::ACCEPTED),
            pair("2", state::PENDING),
            pair("3", state::ACCEPTED),
            pair("4", state::PENDING),
        ];
        let keys: Vec<String> = drop_order(moved).into_iter().map(|p| p.key).collect();
        assert_eq!(keys, ["4", "2", "3", "1"]);
    }
}
