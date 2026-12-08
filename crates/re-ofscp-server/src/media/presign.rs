//! Two-step uploads (§5.8 *Pre-signed uploads (Optional)*;
//! docs/decisions/0029 *Two-step uploads*).
//!
//! `POST /api/media/uploads` describes the file (its `size` and `hash`
//! are required: the returned `Attachment` must hold the values a message
//! is later checked against), charges the uploader's quota for it, and
//! answers an `uploadUrl` on the attachment host. A `PUT` of the bytes to
//! that URL, within [`UPLOAD_WINDOW_SECS`], completes it:
//!
//! 1. the bytes must have the declared size and hash (otherwise `400`, and
//!    the upload still awaits them);
//! 2. a type clients show inline must be confirmed by the bytes (otherwise
//!    the upload is discarded: §5.8 MUST);
//! 3. the bytes are probed for sizes, durations and a thumbnail
//!    (`probe.rs`), and any thumbnail is charged;
//! 4. the upload moves from `awaiting` to `storing` (only one `PUT`, or the
//!    sweeper, wins), and is stored as `upload.rs` stores one.
//!
//! An upload whose bytes never arrive is removed by the sweeper once the
//! window has passed (`sweep.rs`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use ofscp_core::wire::Attachment;
use ofscp_core::{Actor, Authority};
use serde::Deserialize;

use super::form::{self, FilePart};
use super::rows::{self, Charge, NewUpload, UploadRow};
use super::upload::{Prepared, UploadError, hash, local_id};
use super::{Media, PENDING_SECS, slots, sniff, token};
use crate::db::{DbError, doc};

/// How long the bytes of a two-step upload may take to arrive.
pub const UPLOAD_WINDOW_SECS: i64 = 60 * 60;

/// The path below which `uploadUrl`s are, on the attachment host.
pub const PUT_PREFIX: &str = "/media/uploads";

/// The `POST /api/media/uploads` body. `target` is the one field §5.8
/// defines; the rest are this provider's own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UploadRequest {
    pub target: Option<String>,
    /// The file's size in bytes. Required.
    pub size: u64,
    /// The file's `hash`, `sha-256:` and the padded base64 digest.
    /// Required.
    pub hash: String,
    /// The file's type; `application/octet-stream` when absent.
    pub mime: Option<String>,
    pub filename: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
}

/// Why a two-step upload was not started.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// A field is not acceptable: `400`.
    #[error("{0}")]
    Invalid(&'static str),
    /// The file is over the upload limit: `413`.
    #[error("the file is larger than the upload limit")]
    TooLarge,
    /// Storing failed, or the quota is spent.
    #[error(transparent)]
    Upload(#[from] UploadError),
}

/// A started two-step upload.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Started {
    pub upload_url: String,
    pub attachment: Attachment,
}

/// An upload awaiting its bytes, found by its `uploadUrl`.
#[derive(Debug)]
pub struct Awaiting {
    row: UploadRow,
    attachment: Attachment,
}

impl Awaiting {
    /// The uploader, who holds the body's share of the budget.
    pub fn uploader(&self) -> &str {
        &self.row.uploader
    }

    /// The declared size.
    pub fn size(&self) -> u64 {
        self.attachment.size
    }
}

/// Why a `PUT` to an `uploadUrl` was refused.
#[derive(Debug, thiserror::Error)]
pub enum CompleteError {
    /// No upload awaits bytes at this URL (never, no longer, or its window
    /// passed): `404`.
    #[error("no upload awaits bytes here")]
    NotFound,
    /// The bytes were already sent: `409`.
    #[error("this upload's bytes were already sent")]
    Done,
    /// The bytes are not the declared size or hash: `400`; the upload
    /// still awaits them.
    #[error("the bytes do not match the declared {0}")]
    Mismatch(&'static str),
    /// The declared type is one clients show inline and the bytes do not
    /// confirm it: `400`; the upload is discarded.
    #[error("the bytes are not a {0} file")]
    NotConfirmed(String),
    /// Storing failed.
    #[error(transparent)]
    Upload(#[from] UploadError),
}

/// Whether `v` is a `hash` as this provider writes one.
fn is_hash(v: &str) -> bool {
    v.strip_prefix("sha-256:").is_some_and(|b64| {
        B64.decode(b64)
            .is_ok_and(|d| d.len() == 32 && B64.encode(&d) == b64)
    })
}

impl Media {
    /// The URL a two-step upload's bytes are sent to.
    fn upload_url(&self, upload_id: &str, secret: &str) -> String {
        // `base_url` ends in `{SERVE_PREFIX}/`.
        format!("{}uploads/{upload_id}/{secret}", self.base_url)
    }

    /// Start a two-step upload of the file `req` describes, for the local
    /// user `uploader`.
    pub async fn start_upload(
        &self,
        uploader: &Actor,
        req: UploadRequest,
    ) -> Result<Started, StartError> {
        if !is_hash(&req.hash) {
            return Err(StartError::Invalid(
                "hash must be sha-256: and the padded base64 SHA-256 digest of the file",
            ));
        }
        if req.size > self.max_upload_bytes as u64 {
            return Err(StartError::TooLarge);
        }
        let target = match req.target.as_deref() {
            Some(t) => Authority::canonicalize(t)
                .map_err(|_| StartError::Invalid("target is not a valid authority"))?,
            None => self.home.clone(),
        };
        let mime = match req.mime.as_deref() {
            Some(m) => sniff::essence(m).ok_or(StartError::Invalid("mime is not a media type"))?,
            None => sniff::OCTET_STREAM.to_owned(),
        };
        let filename = req.filename.as_deref().and_then(form::filename);
        let upload_id = doc::new_id("att_").map_err(UploadError::from)?;
        let file_token = token::new_token().map_err(UploadError::from)?;
        let secret = token::new_token().map_err(UploadError::from)?;
        let attachment = Attachment {
            id: local_id(&upload_id).map_err(UploadError::from)?,
            url: self.url(&file_token, &token::url_name(filename.as_deref())),
            mime,
            size: req.size,
            filename,
            hash: Some(req.hash),
            width: req.width,
            height: req.height,
            duration_ms: req.duration_ms,
            thumbnail: None,
            expires_at: None,
        };
        let owner = uploader.to_string();
        let now = self.now();
        let doc = doc::json(&attachment).map_err(UploadError::from)?;
        let row = NewUpload {
            upload_id: &upload_id,
            uploader: &owner,
            target: target.as_str(),
            local: target == self.home,
            doc: &doc,
            bytes: req.size,
            sweep_at: now + UPLOAD_WINDOW_SECS,
            created_at: now,
        };
        // The row first, so the sweeper finds whatever follows; then its
        // slot; then the charge, which the row already counts.
        self.rows
            .create_upload_in(&row, rows::AWAITING)
            .await
            .map_err(UploadError::from)?;
        let started = async {
            self.rows
                .create_slot(&upload_id, &hash(secret.as_bytes()))
                .await?;
            let quota = self.user_quota_bytes as u64;
            match self.rows.charge(&owner, req.size, quota).await? {
                Charge::OverQuota => Err(UploadError::OverQuota),
                _ => Ok(()),
            }
        };
        if let Err(e) = started.await {
            self.abandon(&upload_id, &owner, &[]).await;
            return Err(e.into());
        }
        Ok(Started {
            upload_url: self.upload_url(&upload_id, &secret),
            attachment,
        })
    }

    /// The upload awaiting bytes at the `uploadUrl` naming `upload_id` and
    /// `secret`. Looked up before any of the body is read.
    pub async fn awaiting(&self, upload_id: &str, secret: &str) -> Result<Awaiting, CompleteError> {
        if !token::is_token(secret) {
            return Err(CompleteError::NotFound);
        }
        let Some(row) = self
            .rows
            .upload_row(upload_id)
            .await
            .map_err(UploadError::from)?
        else {
            return Err(CompleteError::NotFound);
        };
        let held = self
            .rows
            .slot_secret(upload_id)
            .await
            .map_err(UploadError::from)?;
        // Both sides are hashes, so comparing them leaks nothing useful.
        if held.as_deref() != Some(hash(secret.as_bytes()).as_str()) {
            return Err(CompleteError::NotFound);
        }
        if slots::accepted(&row.state) {
            return Err(CompleteError::Done);
        }
        if row.state != rows::AWAITING || self.now() >= row.sweep_at {
            return Err(CompleteError::NotFound);
        }
        let attachment = serde_json::from_str::<Attachment>(&row.doc)
            .map_err(|_| UploadError::from(DbError::Query("an upload's record".to_owned())))?;
        Ok(Awaiting { row, attachment })
    }

    /// Complete `up` with `bytes`.
    pub async fn complete_upload(&self, up: Awaiting, bytes: Bytes) -> Result<(), CompleteError> {
        let Awaiting { row, attachment } = up;
        if bytes.len() as u64 != attachment.size {
            return Err(CompleteError::Mismatch("size"));
        }
        if attachment.hash.as_deref() != Some(hash(&bytes).as_str()) {
            return Err(CompleteError::Mismatch("hash"));
        }
        let mime = attachment.mime.clone();
        if sniff::shown_inline(&mime) && sniff::sniffed(&bytes) != Some(mime.as_str()) {
            self.discard(&row).await;
            return Err(CompleteError::NotConfirmed(mime));
        }
        let (token, name) = self
            .token_and_name(&attachment.url)
            .ok_or_else(|| UploadError::from(DbError::Query("an upload's url".to_owned())))?;
        let part = FilePart {
            bytes,
            declared: None,
            filename: attachment.filename.clone(),
        };
        let file = Prepared::new(
            rows::ROLE_FILE,
            &row.upload_id,
            row.upload_id.clone(),
            (token, name),
            mime.clone(),
            part,
        );
        let probed = self.probe(&mime, file.bytes(), true).await;
        let made = match probed.thumbnail {
            Some(made) => {
                let part = FilePart {
                    bytes: made.bytes,
                    declared: None,
                    filename: None,
                };
                Some(self.prepare(
                    rows::ROLE_THUMB,
                    &row.upload_id,
                    part,
                    Some(made.mime.to_owned()),
                )?)
            }
            None => None,
        };
        // A thumbnail is charged before the row counts it (an over-count,
        // the safe side); one the quota cannot hold is left out.
        let quota = self.user_quota_bytes as u64;
        let thumb = match made {
            Some(t) => match self
                .rows
                .charge(&row.uploader, t.bytes().len() as u64, quota)
                .await
            {
                Ok(Charge::OverQuota) => None,
                Ok(_) => Some(t),
                Err(e) => return Err(UploadError::from(e).into()),
            },
            None => None,
        };
        let record = Attachment {
            width: probed.width.or(attachment.width),
            height: probed.height.or(attachment.height),
            duration_ms: probed.duration_ms.or(attachment.duration_ms),
            thumbnail: thumb
                .as_ref()
                .map(|t| self.thumbnail(t))
                .transpose()
                .map_err(UploadError::from)?,
            ..attachment
        };
        let objects: Vec<Prepared> = [Some(file), thumb].into_iter().flatten().collect();
        let total: u64 = objects.iter().map(|o| o.bytes().len() as u64).sum();
        let doc = doc::json(&record).map_err(UploadError::from)?;
        let now = self.now();
        let claimed = self
            .rows
            .claim_awaiting(
                &row.upload_id,
                &doc,
                i64::try_from(total).unwrap_or(i64::MAX),
                now + PENDING_SECS,
            )
            .await
            .map_err(UploadError::from)?;
        if !claimed {
            // Another `PUT`, or the sweeper, came first: give back the
            // thumbnail's charge.
            self.give_back(&row.uploader).await;
            return Err(CompleteError::Done);
        }
        // The slot has done its work. Should this fail, the row is past
        // awaiting, so the slot opens nothing, and its removal deletes it.
        if let Err(e) = self.rows.delete_slot(&row.upload_id).await {
            tracing::warn!(
                error = e.kind(),
                upload_id = row.upload_id,
                "deleting an upload's slot"
            );
        }
        if let Err(e) = self.finish(&row.upload_id, row.local, &objects).await {
            self.abandon(&row.upload_id, &row.uploader, &objects).await;
            return Err(e.into());
        }
        Ok(())
    }

    /// Discard an awaiting upload whose bytes were refused: its row first
    /// moves to `removing`, so a concurrent `PUT` cannot claim it, then
    /// goes, with its slot and its charge.
    async fn discard(&self, row: &UploadRow) {
        match self
            .rows
            .start_removal(&row.upload_id, rows::AWAITING, row.claims)
            .await
        {
            Ok(true) => {}
            // Another `PUT`, or the sweeper, has it.
            Ok(false) => return,
            Err(e) => {
                tracing::warn!(error = e.kind(), "discarding a refused upload");
                return;
            }
        }
        self.abandon(&row.upload_id, &row.uploader, &[]).await;
    }

    /// Recount `owner`'s usage from their rows, giving back what no row
    /// counts.
    async fn give_back(&self, owner: &str) {
        if let Err(e) = self.rows.recount(owner).await {
            // Over-counted until usage is next recounted: the safe side.
            tracing::warn!(error = e.kind(), "giving back a thumbnail's bytes failed");
        }
    }

    /// The capability token and URL name of `url`, one of this provider's
    /// attachment URLs.
    fn token_and_name(&self, url: &str) -> Option<(String, String)> {
        let rest = url.strip_prefix(self.base_url.as_str())?;
        let (token, name) = rest.split_once('/')?;
        Some((token.to_owned(), name.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_checked_for_shape() {
        assert!(is_hash(&hash(b"x")));
        assert!(!is_hash("sha-256:"));
        assert!(!is_hash(
            "sha-512:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        ));
        // Unpadded, or the URL-safe alphabet: not as this provider writes it.
        assert!(!is_hash(
            "sha-256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        ));
        assert!(!is_hash(
            "sha-256:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU="
        ));
        // A digest of the wrong length.
        assert!(!is_hash(&format!("sha-256:{}", B64.encode([0u8; 31]))));
    }
}
