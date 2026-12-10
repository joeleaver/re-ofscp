//! Storing an upload (§5.8 *POST /api/media*; docs/decisions/0029).
//!
//! The order makes every crash safe:
//!
//! 1. create the `Upload` row in state `storing`, which names the objects
//!    to delete if nothing finishes the upload, and counts its bytes in
//!    every recount of the uploader's usage from then on;
//! 2. charge the uploader's quota (`MediaUsage`), so it never under-counts;
//! 3. write the objects;
//! 4. create a `MediaObject` row per object: from then on it is served;
//! 5. mark the upload `live`: from then on it can be used.
//!
//! A failure undoes what was done, in reverse, and gives the bytes back by
//! recounting the uploader's usage from their rows. If undoing fails too,
//! the `storing` row stays behind for the sweeper (`sweep.rs`), which
//! finishes it 24 hours on.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use ofscp_core::wire::{Attachment, Thumbnail};
use ofscp_core::{Actor, LocalId};
use sha2::{Digest as _, Sha256};

use super::Media;
use super::form::{FilePart, UploadForm};
use super::rows::{self, Charge, MediaObject, NewUpload};
use super::{PENDING_SECS, PROVIDER_OWNER, sniff, token};
use crate::db::{DbError, doc};
use crate::media::store::StoreError;

/// Why an upload was not stored.
#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    /// The `thumbnail` part is not a raster image: `400`.
    #[error("the thumbnail is not an image")]
    ThumbnailNotImage,
    /// The upload would take the uploader past their quota: `413`.
    #[error("the upload would exceed the account's storage quota")]
    OverQuota,
    /// The database failed.
    #[error("database: {0}")]
    Db(#[from] DbError),
    /// The object store failed.
    #[error("object store: {0}")]
    Store(#[from] StoreError),
    /// The random source failed.
    #[error("{0}")]
    Random(#[from] token::RandomError),
}

/// One object of an upload, ready to store.
pub(super) struct Prepared {
    role: &'static str,
    id: String,
    token: String,
    name: String,
    key: String,
    mime: String,
    hash: String,
    width: Option<u32>,
    height: Option<u32>,
    filename: Option<String>,
    bytes: Bytes,
}

impl Prepared {
    /// Object `id` of upload `upload_id` in role `role`, served at
    /// `(token, name)`, recorded as `mime`, holding `part`.
    pub(super) fn new(
        role: &'static str,
        upload_id: &str,
        id: String,
        (token, name): (String, String),
        mime: String,
        part: FilePart,
    ) -> Self {
        let (width, height) = sniff::dimensions(&mime, &part.bytes).unzip();
        Self {
            role,
            token,
            name,
            key: format!("media/{upload_id}/{role}"),
            hash: hash(&part.bytes),
            id,
            mime,
            width,
            height,
            filename: part.filename,
            bytes: part.bytes,
        }
    }

    /// The bytes.
    pub(super) fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    fn row(&self, upload_id: &str) -> MediaObject {
        MediaObject {
            token: self.token.clone(),
            upload_id: upload_id.to_owned(),
            role: self.role.to_owned(),
            object_key: self.key.clone(),
            mime: self.mime.clone(),
            size: i64::try_from(self.bytes.len()).unwrap_or(i64::MAX),
            filename: self.filename.clone().unwrap_or_default(),
            name: self.name.clone(),
            hash: self.hash.clone(),
        }
    }
}

/// `hash` of `bytes` (§5.8): `sha-256:` and the digest in padded base64.
pub fn hash(bytes: &[u8]) -> String {
    format!("sha-256:{}", B64.encode(Sha256::digest(bytes)))
}

pub(super) fn local_id(id: &str) -> Result<LocalId, DbError> {
    LocalId::new(id).map_err(|_| DbError::Query("a minted id is not a local id".to_owned()))
}

impl Media {
    /// Store `form`, uploaded by the local user `uploader`, and return its
    /// hosted `Attachment`.
    pub async fn upload(
        &self,
        uploader: &Actor,
        form: UploadForm,
    ) -> Result<Attachment, UploadError> {
        let quota = self.user_quota_bytes as u64;
        self.store_upload(&uploader.to_string(), quota, form).await
    }

    /// Store `file` as an upload the provider owns itself
    /// ([`PROVIDER_OWNER`]), local to this provider: its icon
    /// (docs/decisions/0029 *Provider icon*). It is charged to no account,
    /// and no quota limits it; the caller has bounded its size.
    pub async fn upload_as_provider(&self, file: FilePart) -> Result<Attachment, UploadError> {
        let form = UploadForm {
            file,
            thumbnail: None,
            target: None,
            width: None,
            height: None,
            duration_ms: None,
        };
        self.store_upload(PROVIDER_OWNER, u64::MAX, form).await
    }

    /// Store `form` for `owner` (an `Upload.uploader`), charging its bytes
    /// to `owner`'s usage within `quota`.
    async fn store_upload(
        &self,
        owner: &str,
        quota: u64,
        form: UploadForm,
    ) -> Result<Attachment, UploadError> {
        let upload_id = doc::new_id("att_")?;
        let file = self.prepare(rows::ROLE_FILE, &upload_id, form.file, None)?;
        // What the bytes show wins over what the uploader supplied (§5.8
        // *Dimensions and duration*); a thumbnail is made only when the
        // uploader sent none.
        let probed = self
            .probe(&file.mime, &file.bytes, form.thumbnail.is_none())
            .await;
        let thumb = match (form.thumbnail, probed.thumbnail) {
            (Some(part), _) => {
                let mime = sniff::thumbnail_type(&part.bytes)
                    .ok_or(UploadError::ThumbnailNotImage)?
                    .to_owned();
                Some(self.prepare(rows::ROLE_THUMB, &upload_id, part, Some(mime))?)
            }
            (None, Some(made)) => {
                let part = FilePart {
                    bytes: made.bytes,
                    declared: None,
                    filename: None,
                };
                let mime = Some(made.mime.to_owned());
                Some(self.prepare(rows::ROLE_THUMB, &upload_id, part, mime)?)
            }
            (None, None) => None,
        };
        let target = form.target.unwrap_or_else(|| self.home.clone());
        let local = target == self.home;
        let attachment = Attachment {
            id: local_id(&file.id)?,
            mime: file.mime.clone(),
            url: self.url(&file.token, &file.name),
            size: file.bytes.len() as u64,
            filename: file.filename.clone(),
            hash: Some(file.hash.clone()),
            width: file.width.or(probed.width).or(form.width),
            height: file.height.or(probed.height).or(form.height),
            duration_ms: probed.duration_ms.or(form.duration_ms),
            thumbnail: thumb.as_ref().map(|t| self.thumbnail(t)).transpose()?,
            expires_at: None,
        };
        let objects: Vec<Prepared> = [Some(file), thumb].into_iter().flatten().collect();
        let total: u64 = objects.iter().map(|o| o.bytes.len() as u64).sum();
        let now = self.now();
        let doc = doc::json(&attachment)?;
        let row = NewUpload {
            upload_id: &upload_id,
            uploader: owner,
            target: target.as_str(),
            local,
            doc: &doc,
            bytes: total,
            // An upload still storing a pending period on is the
            // sweeper's to finish; once live, a remote one never is swept
            // (`set_live`).
            sweep_at: now + PENDING_SECS,
            created_at: now,
        };
        self.rows.create_upload(&row).await?;
        let charged = match self.rows.charge(owner, total, quota).await {
            Ok(c) => c,
            Err(e) => {
                self.abandon(&upload_id, owner, &[]).await;
                return Err(e.into());
            }
        };
        if charged == Charge::OverQuota {
            self.abandon(&upload_id, owner, &[]).await;
            return Err(UploadError::OverQuota);
        }
        if let Err(e) = self.finish(&upload_id, local, &objects).await {
            self.abandon(&upload_id, owner, &objects).await;
            return Err(e);
        }
        Ok(attachment)
    }

    /// Steps 3–5: write the objects, make them servable, make the upload
    /// usable.
    pub(super) async fn finish(
        &self,
        upload_id: &str,
        local: bool,
        objects: &[Prepared],
    ) -> Result<(), UploadError> {
        for o in objects {
            self.store.put(&o.key, o.bytes.clone(), &o.mime).await?;
        }
        for o in objects {
            self.rows.create_object(&o.row(upload_id)).await?;
        }
        if !self.rows.set_live(upload_id, local).await? {
            return Err(
                DbError::Vanished("the upload row went away while storing".to_owned()).into(),
            );
        }
        Ok(())
    }

    /// Undo a failed upload: stop serving its objects, delete them, delete
    /// its row, give its bytes back. Stops at the first failure, leaving the
    /// `storing` row (and any charge) for the sweeper.
    pub(super) async fn abandon(&self, upload_id: &str, owner: &str, objects: &[Prepared]) {
        for o in objects {
            if let Err(e) = self.rows.delete_object(&o.token).await {
                tracing::warn!(
                    error = e.kind(),
                    upload_id,
                    "abandoning an upload: object row"
                );
                return;
            }
        }
        for o in objects {
            if let Err(e) = self.store.delete(&o.key).await {
                tracing::warn!(error = %e, upload_id, "abandoning an upload: object");
                return;
            }
        }
        // A two-step upload's slot (`presign.rs`); none for a single step.
        if let Err(e) = self.rows.delete_slot(upload_id).await {
            tracing::warn!(error = e.kind(), upload_id, "abandoning an upload: slot");
            return;
        }
        if let Err(e) = self.rows.delete_upload(upload_id).await {
            tracing::warn!(error = e.kind(), upload_id, "abandoning an upload: row");
            return;
        }
        if let Err(e) = self.rows.recount(owner).await {
            // Over-counted until usage is next recounted: the safe side.
            tracing::warn!(
                error = e.kind(),
                "giving back an abandoned upload's bytes failed"
            );
        }
    }

    /// An object of upload `upload_id`, typed `mime` (a thumbnail's, from
    /// its signature) or as [`sniff::determine`] decides.
    pub(super) fn prepare(
        &self,
        role: &'static str,
        upload_id: &str,
        part: FilePart,
        mime: Option<String>,
    ) -> Result<Prepared, UploadError> {
        let mime = mime.unwrap_or_else(|| sniff::determine(part.declared.as_deref(), &part.bytes));
        let id = if role == rows::ROLE_FILE {
            upload_id.to_owned()
        } else {
            doc::new_id("att_")?
        };
        let token = token::new_token()?;
        let name = token::url_name(part.filename.as_deref());
        Ok(Prepared::new(
            role,
            upload_id,
            id,
            (token, name),
            mime,
            part,
        ))
    }

    pub(super) fn thumbnail(&self, t: &Prepared) -> Result<Thumbnail, DbError> {
        Ok(Thumbnail {
            id: local_id(&t.id)?,
            mime: t.mime.clone(),
            url: self.url(&t.token, &t.name),
            size: t.bytes.len() as u64,
            filename: t.filename.clone(),
            hash: Some(t.hash.clone()),
            width: t.width,
            height: t.height,
            duration_ms: None,
            expires_at: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_sha256_in_padded_base64() {
        assert_eq!(
            hash(b""),
            "sha-256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }
}
