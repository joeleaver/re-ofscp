//! The records of a pre-signed upload (§5.8 *Pre-signed uploads*;
//! docs/decisions/0029 *Two-step uploads*): an `Upload` row in state
//! [`AWAITING`] and its `UploadSlot`, which holds the hash of the secret
//! in its `uploadUrl`.

use serde::Deserialize;

use super::rows::{AWAITING, LIVE, MediaRows, STORING, upload};
use crate::db::{DbError, Ql};

/// An `UploadSlot` row.
#[derive(Debug, Deserialize)]
struct SlotRow {
    secret: String,
}

fn slot(upload_id: &str) -> Ql {
    Ql::new("UploadSlot.filter(.upload_id == ").str(upload_id)
}

impl MediaRows {
    /// Create upload `upload_id`'s slot, holding `secret`, the hash of the
    /// secret in its `uploadUrl`.
    pub async fn create_slot(&self, upload_id: &str, secret: &str) -> Result<(), DbError> {
        let q = Ql::new("UploadSlot.create({ upload_id: ")
            .str(upload_id)
            .raw(", secret: ")
            .str(secret)
            .raw(" })");
        self.db().write_one_object(&q).await.map(|_| ())
    }

    /// The secret hash in upload `upload_id`'s slot, if it has one.
    pub async fn slot_secret(&self, upload_id: &str) -> Result<Option<String>, DbError> {
        let q = slot(upload_id).raw(")");
        Ok(self
            .db()
            .fetch::<SlotRow>(&q)
            .await?
            .pop()
            .map(|r| r.data.secret))
    }

    /// Delete upload `upload_id`'s slot, if it has one.
    pub async fn delete_slot(&self, upload_id: &str) -> Result<(), DbError> {
        self.db().execute(&slot(upload_id).raw(").delete()")).await
    }

    /// Move upload `upload_id` from [`AWAITING`] to [`STORING`], recording
    /// what its bytes showed: `doc`, its `bytes` (file and thumbnail) and
    /// when the sweeper finishes it if storing never ends. Whether it was
    /// awaiting: only one sender of the bytes, or the sweeper, wins.
    pub async fn claim_awaiting(
        &self,
        upload_id: &str,
        doc: &str,
        bytes: i64,
        sweep_at: i64,
    ) -> Result<bool, DbError> {
        let q = upload(upload_id)
            .raw(" && .state == ")
            .str(AWAITING)
            .raw(").update({ state: ")
            .str(STORING)
            .raw(", doc: ")
            .str(doc)
            .raw(", bytes: ")
            .int(bytes)
            .raw(", sweep_at: ")
            .int(sweep_at)
            .raw(" })");
        self.wrote(q).await
    }
}

impl MediaRows {
    /// Leave the thumbnail out of upload `upload_id`, still [`STORING`]:
    /// record `doc` and `bytes` (the file's alone). Whether it was storing.
    pub async fn drop_thumbnail(
        &self,
        upload_id: &str,
        doc: &str,
        bytes: i64,
    ) -> Result<bool, DbError> {
        let q = upload(upload_id)
            .raw(" && .state == ")
            .str(STORING)
            .raw(").update({ doc: ")
            .str(doc)
            .raw(", bytes: ")
            .int(bytes)
            .raw(" })");
        self.wrote(q).await
    }
}

/// Whether `state` is one an upload is in once its bytes were accepted.
pub fn accepted(state: &str) -> bool {
    state == STORING || state == LIVE
}
