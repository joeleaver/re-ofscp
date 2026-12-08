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
/// Uploads visited per batch.
const BATCH: u64 = 100;
/// Batches per pass at most, so one pass cannot run unbounded when uploads
/// stay due (a removal stopped by a claim is retried next pass).
const MAX_BATCHES: usize = 20;

/// What one sweeper pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Uploads visited.
    pub visited: usize,
    /// Uploads removed.
    pub removed: usize,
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
    /// One sweeper pass at `now` (unix seconds).
    pub async fn sweep(&self, now: i64) -> Result<Swept, SweepError> {
        let mut swept = Swept::default();
        for _ in 0..MAX_BATCHES {
            let batch = self.rows.due(now, BATCH).await?;
            let full = batch.len() as u64 == BATCH;
            for row in batch {
                swept.visited += 1;
                if let Visit::Removed = self.visit(row, now).await? {
                    swept.removed += 1;
                }
            }
            if !full {
                break;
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
                Ok(s) => tracing::info!(removed = s.removed, "removed unreferenced uploads"),
                Err(e) => tracing::warn!(error = %e, "sweeping uploads failed"),
            }
        }
    }

    async fn visit(&self, row: UploadRow, now: i64) -> Result<Visit, SweepError> {
        match row.state.as_str() {
            rows::REMOVING => {
                self.finish_removal(&row).await?;
                Ok(Visit::Removed)
            }
            rows::STORING => self.remove(&row, rows::STORING).await,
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
    async fn visit_local(&self, row: UploadRow, now: i64) -> Result<Visit, SweepError> {
        let Some(url) = file_url(&row) else {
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
            uploader: &row.uploader,
            url: &url,
        };
        let mut kept = false;
        let mut revisit: Option<i64> = None;
        for u in self.uses_of(&row).await? {
            if u.claimed_at > now.saturating_sub(STALE_SECS) {
                // Its writer may not have written the holder yet.
                let at = u.claimed_at.saturating_add(STALE_SECS);
                revisit = Some(revisit.map_or(at, |r| r.min(at)));
            } else if holders::holds(self.rows.db(), &u.holder, held).await? {
                kept = true;
            } else {
                self.drop_use(&u).await?;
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
        self.remove(&row, rows::LIVE).await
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
