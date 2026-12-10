//! The media sweeper (§5.8 *Revocation*; docs/decisions/0029): a
//! background task, like the replay janitor, that visits every upload whose
//! `sweep_at` has passed.
//!
//! * A **live local** upload: each use row older than
//!   [`STALE_SECS`](super::refs::STALE_SECS) is checked against its holder
//!   (`holders.rs`), and deleted, guarded on its `claimed_at`, if the
//!   holder no longer holds the upload. With a use still held, the upload
//!   is not visited again until a release; with only younger uses, it is
//!   visited again when they grow stale; with none, it is removed.
//! * A **live remote** upload is never removed for want of uses: its uses
//!   are on providers this one cannot see. It loses its `sweep_at`.
//! * An upload still **storing** its pending period on was left by an
//!   upload that died; it is removed.
//! * One already **removing** was left by a sweep that died midway; its
//!   removal is finished.
//!
//! Removal first moves the upload to `removing` by a write guarded on the
//! `claims` read before its uses were listed, so a claim landing meanwhile
//! stops it (`refs.rs`). Then its `MediaObject` rows go (its URLs answer
//! `404` at once), then its objects in the store, its leftover use rows
//! and its row, and the uploader's usage is recounted from their rows.
//!
//! A pass visits each of the oldest [`MAX_VISITS`] due uploads once,
//! oldest `sweep_at` first (`due.rs`). If the object store fails to delete
//! an upload's objects, that upload stays `removing`, its retry is put off
//! for longer after each failure (up to an hour), and the pass moves on,
//! so uploads whose removal keeps failing cannot hold up the others, in
//! this pass or later ones.

use std::sync::Arc;
use std::time::Duration;

use ofscp_core::wire::Attachment;

use super::Media;
use super::holders::{self, Held};
use super::refs::STALE_SECS;
use super::rows::{self, UploadRow};
use super::store::StoreError;
use crate::db::DbError;

/// How often the sweeper runs.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// Uploads visited per pass at most, oldest `sweep_at` first, so one pass
/// cannot run unbounded; the rest are visited by the next.
pub const MAX_VISITS: usize = 2_000;

/// What one sweeper pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Uploads visited.
    pub visited: usize,
    /// Uploads removed.
    pub removed: usize,
    /// Uploads whose removal the object store failed: still `removing`,
    /// retried by a later pass once their backoff ends.
    pub failed: usize,
}

/// Why a sweeper pass stopped.
#[derive(Debug, thiserror::Error)]
pub enum SweepError {
    /// The database failed.
    #[error("database: {0}")]
    Db(#[from] DbError),
    /// The object store failed to delete an object.
    #[error("object store: {0}")]
    Store(#[from] StoreError),
}

/// What a visit decided.
enum Visit {
    Kept,
    Removed,
}

impl Media {
    /// One sweeper pass at `now` (unix seconds), visiting at most
    /// [`MAX_VISITS`] uploads: [`Media::sweep_visiting`].
    pub async fn sweep(&self, now: i64) -> Result<Swept, SweepError> {
        self.sweep_visiting(now, MAX_VISITS).await
    }

    /// One sweeper pass at `now` (unix seconds): each of the oldest
    /// `limit` due uploads is visited at most once, oldest `sweep_at`
    /// first. An object the store fails to delete is logged, its upload's
    /// retry put off ([`MediaRows::defer_removal`]), and the pass goes on
    /// to the others; a database failure ends the pass.
    ///
    /// [`MediaRows::defer_removal`]: super::rows::MediaRows::defer_removal
    pub async fn sweep_visiting(&self, now: i64, limit: usize) -> Result<Swept, SweepError> {
        // Never before rows from before `claims` are made whole
        // (`backfill.rs`): they would stop the pass, or lose their
        // reactions' images.
        self.run_backfill().await?;
        let mut swept = Swept::default();
        for due in self.rows.due(now, limit).await? {
            // Read afresh: a claim, a release or a removal may have
            // landed since it was listed, and `claims` must be read
            // before its uses are.
            let Some(row) = self.rows.upload_row(&due.upload_id).await? else {
                continue;
            };
            if row.sweep_at <= 0 || row.sweep_at > now {
                continue;
            }
            swept.visited += 1;
            match self.visit(&row, now).await {
                Ok(Visit::Removed) => swept.removed += 1,
                Ok(Visit::Kept) => {}
                Err(SweepError::Store(e)) => {
                    // Put its retry off, so that removals that keep
                    // failing cannot fill every pass. If something
                    // changed it meanwhile, it is left as that write left
                    // it.
                    let deferred = self.rows.defer_removal(&row, now).await?;
                    tracing::warn!(
                        upload_id = due.upload_id,
                        failures = row.removal_failures.unwrap_or(0).max(0).saturating_add(1),
                        deferred,
                        error = %e,
                        "removing an upload's objects failed; retried later"
                    );
                    swept.failed += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(swept)
    }

    /// Run [`Media::sweep`] now and every [`SWEEP_INTERVAL`] until the task
    /// is dropped.
    pub async fn sweep_forever(self: Arc<Self>) {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match self.sweep(self.now()).await {
                Ok(Swept { removed: 0, .. }) => {}
                Ok(s) => tracing::info!(
                    removed = s.removed,
                    failed = s.failed,
                    "removed unreferenced uploads"
                ),
                Err(e) => tracing::warn!(error = %e, "sweeping uploads failed"),
            }
        }
    }

    async fn visit(&self, row: &UploadRow, now: i64) -> Result<Visit, SweepError> {
        match row.state.as_str() {
            rows::REMOVING => {
                self.finish_removal(row).await?;
                Ok(Visit::Removed)
            }
            rows::STORING => self.remove(row, rows::STORING).await,
            // Its window passed without its bytes (`presign.rs`).
            rows::AWAITING => self.remove(row, rows::AWAITING).await,
            rows::LIVE if !row.local => {
                self.rows
                    .set_sweep_at(&row.upload_id, row.claims, 0)
                    .await?;
                Ok(Visit::Kept)
            }
            rows::LIVE => self.visit_local(row, now).await,
            other => {
                tracing::warn!(
                    upload_id = row.upload_id,
                    state = other,
                    "an upload in an unknown state is left alone"
                );
                self.rows
                    .set_sweep_at(&row.upload_id, row.claims, 0)
                    .await?;
                Ok(Visit::Kept)
            }
        }
    }

    /// Visit a live local upload: recheck its uses, remove it if none is
    /// left. `row.claims` was read before the uses are listed here.
    async fn visit_local(&self, row: &UploadRow, now: i64) -> Result<Visit, SweepError> {
        let Some(url) = file_url(row) else {
            // Without its record nothing can be checked against it; such a
            // row is never written, so keep it rather than guess.
            tracing::warn!(
                upload_id = row.upload_id,
                "an upload's record is unreadable"
            );
            self.rows
                .set_sweep_at(&row.upload_id, row.claims, 0)
                .await?;
            return Ok(Visit::Kept);
        };
        let held = Held {
            upload_id: &row.upload_id,
            url: &url,
        };
        let mut kept = false;
        let mut revisit: Option<i64> = None;
        for u in self.uses_of(row).await? {
            if u.claimed_at > now.saturating_sub(STALE_SECS) {
                // Its writer may not have written the holder yet.
                let at = u.claimed_at.saturating_add(STALE_SECS);
                revisit = Some(revisit.map_or(at, |r| r.min(at)));
            } else if holders::holds(self.rows.db(), &u.holder, held).await? {
                kept = true;
            } else {
                self.rows.drop_use(&u).await?;
            }
        }
        if kept {
            self.rows
                .set_sweep_at(&row.upload_id, row.claims, 0)
                .await?;
            return Ok(Visit::Kept);
        }
        if let Some(at) = revisit {
            self.rows
                .set_sweep_at(&row.upload_id, row.claims, at.max(now.saturating_add(1)))
                .await?;
            return Ok(Visit::Kept);
        }
        self.remove(row, rows::LIVE).await
    }

    /// Remove an upload in state `from`, unless a claim or release has
    /// landed since `row` was read.
    async fn remove(&self, row: &UploadRow, from: &str) -> Result<Visit, SweepError> {
        if !self
            .rows
            .start_removal(&row.upload_id, from, row.claims)
            .await?
        {
            return Ok(Visit::Kept);
        }
        self.finish_removal(row).await?;
        Ok(Visit::Removed)
    }

    /// Remove an upload in state `removing`. Each step can run again, so a
    /// sweep that dies midway is finished by the next.
    async fn finish_removal(&self, row: &UploadRow) -> Result<(), SweepError> {
        let id = &row.upload_id;
        self.rows.delete_objects_of(id).await?;
        for role in [rows::ROLE_FILE, rows::ROLE_THUMB] {
            // On a failure the row stays, still removing, and names the
            // objects for the next pass.
            self.store.delete(&format!("media/{id}/{role}")).await?;
        }
        self.rows.delete_uses_of(id).await?;
        self.rows.delete_slot(id).await?;
        self.rows.delete_upload(id).await?;
        Ok(self.rows.recount(&row.uploader).await?)
    }
}

/// The file URL in an upload's record.
fn file_url(row: &UploadRow) -> Option<String> {
    serde_json::from_str::<Attachment>(&row.doc)
        .ok()
        .map(|a| a.url)
}
