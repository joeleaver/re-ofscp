//! The log row's side of moving a direct conversation's log to another
//! `dmId` (`relog.rs`): its states past `open`, and its generation.
//!
//! **Generations.** A rebuilt log hands its positions out afresh, so a
//! cursor issued before no longer marks the same point (§7.4 *Cursors
//! across a merge*, lost-conn/ofscp#78; docs/decisions/0036). The log row
//! keeps a generation, absent (0) until the first rebuild, and every
//! timeline cursor carries the generation it was issued in
//! (`pager::Mark`); a cursor of another generation is one the log cannot
//! place. A rebuilt log takes a generation above both its own and the
//! moved log's ([`next_generation`]), so neither log's earlier cursors,
//! nor the old `dmId`'s, ever match it.

use super::{DM_GROUP, LogRow, by_channel, new_counts, state};
use crate::db::{Db, DbError, Ql};

/// The state and last position of `channel_id`'s log, whatever its
/// state: `None` when it has none (`relog.rs`).
pub async fn raw_state(db: &Db, channel_id: &str) -> Result<Option<(String, i64)>, DbError> {
    let q = by_channel(channel_id).raw(")");
    Ok(db
        .fetch::<LogRow>(&q)
        .await?
        .into_iter()
        .next()
        .map(|r| (r.data.state, r.data.last_seq)))
}

/// The generation of `channel_id`'s log, whatever its state: 0 when it
/// has none, or was never rebuilt.
pub async fn generation(db: &Db, channel_id: &str) -> Result<i64, DbError> {
    let q = by_channel(channel_id).raw(")");
    Ok(db
        .fetch::<LogRow>(&q)
        .await?
        .into_iter()
        .next()
        .map_or(0, |r| r.data.generation()))
}

/// The generation the log of `new` takes when the log of `old` is merged
/// into it (or moved to it): above both, so no cursor of either matches
/// it. It is read while `new` is still `merging`, before
/// [`reopen_uncounted`] writes it, so a move resumed after a crash
/// computes the same one.
pub async fn next_generation(db: &Db, old: &str, new: &str) -> Result<i64, DbError> {
    let highest = generation(db, old).await?.max(generation(db, new).await?);
    Ok(highest.saturating_add(1))
}

/// Move `channel_id`'s log from state `from` to `to`, if it is in `from`
/// (and, for an open log, if nothing is pending and no position was taken
/// after `last_seq`). Returns whether it applied.
pub async fn set_state(
    db: &Db,
    channel_id: &str,
    from: &str,
    last_seq: i64,
    to: &str,
) -> Result<bool, DbError> {
    let mut q = by_channel(channel_id).raw(" && .state == ").str(from);
    if from == state::OPEN {
        q = q
            .raw(" && .pending_id == \"\" && .last_seq == ")
            .int(last_seq);
    }
    let q = q.raw(").update({ state: ").str(to).raw(" })");
    Ok(!db.write_one_object(&q).await?.into_objects().is_empty())
}

/// Create the log of the direct conversation `dm_id` in state `state`,
/// empty, if it has none (`relog.rs`), guarded on `guarded`
/// (`Ql::guarded_on`): the conversation's local guests.
pub async fn create_in(
    db: &Db,
    dm_id: &str,
    state: &str,
    guarded: &[String],
) -> Result<(), DbError> {
    let q = Ql::new("ChannelLog.create({ channel_id: ")
        .guarded_on_all(guarded)
        .str(dm_id)
        .raw(", group_id: ")
        .str(DM_GROUP)
        .raw(", last_seq: 0, state: ")
        .str(state)
        .raw(", purged_at: 0");
    match db.execute(&new_counts(q)).await {
        Ok(()) | Err(DbError::Conflict(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Open the merged log of `channel_id` again, in generation
/// `generation` ([`next_generation`]), with positions `1..=last_seq`
/// handed out and its messages to be numbered (the state
/// `mark_uncounted` leaves), if it is still `merging` (`relog.rs`).
/// Returns whether it applied.
pub async fn reopen_uncounted(
    db: &Db,
    channel_id: &str,
    last_seq: i64,
    generation: i64,
) -> Result<bool, DbError> {
    let q = by_channel(channel_id)
        .raw(" && .state == ")
        .str(state::MERGING)
        .raw(").update({ state: ")
        .str(state::OPEN)
        .raw(", last_seq: ")
        .int(last_seq)
        .raw(", generation: ")
        .int(generation)
        .raw(", counted: 0, message_count: 0, pending_id: \"\", pending_author: \"\", ")
        .raw("pending_parent: \"\" })");
    Ok(!db.write_one_object(&q).await?.into_objects().is_empty())
}
