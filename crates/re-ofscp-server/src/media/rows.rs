//! Media rows in rhypedb (`Upload`, `MediaObject`, `MediaUsage` in
//! `schema.rhype`; docs/decisions/0029).

use std::sync::Arc;

use serde::Deserialize;

use crate::db::{Db, DbError, Ql};

/// Tries at a compare-and-set on a `MediaUsage` row that others write
/// meanwhile.
const USAGE_ATTEMPTS: usize = 16;

/// `Upload.state` while its bytes are being written.
pub const STORING: &str = "storing";
/// `Upload.state` once it can be used and served.
pub const LIVE: &str = "live";

/// `MediaObject.role` of an upload's file.
pub const ROLE_FILE: &str = "file";
/// `MediaObject.role` of an upload's thumbnail.
pub const ROLE_THUMB: &str = "thumb";

/// A new `Upload` row.
#[derive(Debug, Clone)]
pub struct NewUpload<'a> {
    pub upload_id: &'a str,
    pub uploader: &'a str,
    pub target: &'a str,
    pub local: bool,
    /// The hosted `Attachment`, JSON.
    pub doc: &'a str,
    pub bytes: u64,
    /// Unix seconds after which a pending local upload may be swept; 0
    /// never.
    pub sweep_at: i64,
    pub created_at: i64,
}

/// A servable object (`MediaObject`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MediaObject {
    /// The capability token in its URL.
    pub token: String,
    /// The upload it belongs to.
    pub upload_id: String,
    /// [`ROLE_FILE`] or [`ROLE_THUMB`].
    pub role: String,
    /// Where its bytes are in the object store.
    pub object_key: String,
    /// Its recorded media type.
    pub mime: String,
    /// Its size in bytes.
    pub size: i64,
    /// The client's file name, or empty.
    pub filename: String,
    /// The URL's last segment.
    pub name: String,
    /// Its `hash` (`sha-256:…`).
    pub hash: String,
}

#[derive(Debug, Deserialize)]
struct Usage {
    bytes: i64,
}

#[derive(Debug, Deserialize)]
struct Uploader {
    uploader: String,
}

#[derive(Debug, Deserialize)]
struct UploadId {
    upload_id: String,
}

/// Uploads [`MediaRows::move_uploads`] reads per batch.
const MOVE_BATCH: u64 = 100;

/// An account's `MediaUsage` row, as [`MediaRows::usage_due`] lists it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UsageRow {
    /// The account (its canonical actor).
    pub owner: String,
    /// The bytes it is charged for.
    pub bytes: i64,
}

/// Upload rows summed per query by [`MediaRows::uploaded_bytes`].
const SUM_PAGE: usize = 1000;

/// The outcome of [`MediaRows::charge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charge {
    /// Charged.
    Charged,
    /// The charge would take the owner past their quota; nothing charged.
    OverQuota,
}

/// Media rows.
pub struct MediaRows {
    db: Arc<Db>,
}

fn usage_of(owner: &str) -> Ql {
    Ql::new("MediaUsage.filter(.owner == ").str(owner)
}

fn upload(upload_id: &str) -> Ql {
    Ql::new("Upload.filter(.upload_id == ").str(upload_id)
}

fn to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl MediaRows {
    /// Rows in `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self { db }
    }

    /// Add `bytes` to `owner`'s usage, unless that takes it past `quota`.
    pub async fn charge(&self, owner: &str, bytes: u64, quota: u64) -> Result<Charge, DbError> {
        let bytes = to_i64(bytes);
        let quota = to_i64(quota);
        for _ in 0..USAGE_ATTEMPTS {
            let current = self.usage(owner).await?;
            let next = current.unwrap_or(0).saturating_add(bytes);
            if next > quota {
                return Ok(Charge::OverQuota);
            }
            if self.swap_usage(owner, current, next).await? {
                return Ok(Charge::Charged);
            }
        }
        Err(DbError::Contended("media usage".to_owned()))
    }

    /// Take `bytes` off `owner`'s usage (not below zero).
    pub async fn credit(&self, owner: &str, bytes: u64) -> Result<(), DbError> {
        let bytes = to_i64(bytes);
        for _ in 0..USAGE_ATTEMPTS {
            let Some(current) = self.usage(owner).await? else {
                return Ok(());
            };
            let next = current.saturating_sub(bytes).max(0);
            if self.swap_usage(owner, Some(current), next).await? {
                return Ok(());
            }
        }
        Err(DbError::Contended("media usage".to_owned()))
    }

    /// `owner`'s usage, `None` if they have no row.
    pub async fn usage(&self, owner: &str) -> Result<Option<i64>, DbError> {
        let q = usage_of(owner).raw(")");
        Ok(self
            .db
            .fetch::<Usage>(&q)
            .await?
            .pop()
            .map(|r| r.data.bytes))
    }

    /// Set `owner`'s usage to `next` if it is still `current` (`None`: no
    /// row). Whether it was set.
    async fn swap_usage(
        &self,
        owner: &str,
        current: Option<i64>,
        next: i64,
    ) -> Result<bool, DbError> {
        let Some(current) = current else {
            let q = Ql::new("MediaUsage.create({ owner: ")
                .actor(owner)
                .raw(", bytes: ")
                .int(next)
                .raw(", recounted_at: 0 })");
            return match self.db.write_one_object(&q).await {
                Ok(_) => Ok(true),
                Err(DbError::Conflict(_)) => Ok(false),
                Err(e) => Err(e),
            };
        };
        let q = usage_of(owner)
            .raw(" && .bytes == ")
            .int(current)
            .raw(").update({ bytes: ")
            .int(next)
            .raw(" })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Give `owner` a usage row of zero if they have none, for the recount
    /// to correct from their uploads. Whether one was created (false if a
    /// row exists, or a charge created one meanwhile).
    pub async fn adopt_usage(&self, owner: &str) -> Result<bool, DbError> {
        if self.usage(owner).await?.is_some() {
            return Ok(false);
        }
        self.swap_usage(owner, None, 0).await
    }

    /// The uploaders of up to `limit` `Upload` rows from `offset`, one per
    /// row, in no particular order (see [`Self::uploaded_bytes`] on paging
    /// by offset).
    pub async fn uploaders(&self, offset: u64, limit: usize) -> Result<Vec<String>, DbError> {
        let q = Ql::new("Upload.offset(")
            .uint(offset)
            .raw(").limit(")
            .uint(limit as u64)
            .raw(")");
        Ok(self
            .db
            .fetch::<Uploader>(&q)
            .await?
            .into_iter()
            .map(|r| r.data.uploader)
            .collect())
    }

    /// Up to `limit` usage rows not recounted since `before` (unix
    /// seconds), in no particular order.
    pub async fn usage_due(&self, before: i64, limit: usize) -> Result<Vec<UsageRow>, DbError> {
        let q = Ql::new("MediaUsage.filter(.recounted_at < ")
            .int(before)
            .raw(").limit(")
            .uint(limit as u64)
            .raw(")");
        Ok(self
            .db
            .fetch::<UsageRow>(&q)
            .await?
            .into_iter()
            .map(|r| r.data)
            .collect())
    }

    /// The bytes of every `Upload` row of `owner`, whatever its state: what
    /// their usage should be once nothing is in flight.
    ///
    /// The pinned rhypedb has no `order_by`, so the pages are by offset over
    /// an unordered result: a row created or deleted while it reads can
    /// shift a page, skipping or repeating a row. That total is then off for
    /// one look only, and the recount corrects nothing until two looks agree
    /// (`media/recount.rs`).
    pub async fn uploaded_bytes(&self, owner: &str) -> Result<i64, DbError> {
        let mut total: i64 = 0;
        let mut offset: u64 = 0;
        loop {
            let q = Ql::new("Upload.filter(.uploader == ")
                .str(owner)
                .raw(").offset(")
                .uint(offset)
                .raw(").limit(")
                .uint(SUM_PAGE as u64)
                .raw(")");
            let page = self.db.fetch::<Usage>(&q).await?;
            let n = page.len();
            total = page
                .iter()
                .fold(total, |t, r| t.saturating_add(r.data.bytes));
            if n < SUM_PAGE {
                return Ok(total);
            }
            offset += n as u64;
        }
    }

    /// Mark `owner`'s usage recounted at `now`, setting it to `to` if it is
    /// still `from`. Whether it was still `from` (if not, nothing changed).
    pub async fn recounted(
        &self,
        owner: &str,
        from: i64,
        to: i64,
        now: i64,
    ) -> Result<bool, DbError> {
        let q = usage_of(owner)
            .raw(" && .bytes == ")
            .int(from)
            .raw(").update({ bytes: ")
            .int(to)
            .raw(", recounted_at: ")
            .int(now)
            .raw(" })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Mark `owner`'s usage recounted at `now`, whatever it holds.
    pub async fn mark_recounted(&self, owner: &str, now: i64) -> Result<(), DbError> {
        let q = usage_of(owner)
            .raw(").update({ recounted_at: ")
            .int(now)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Create an `Upload` row in state [`STORING`].
    pub async fn create_upload(&self, u: &NewUpload<'_>) -> Result<(), DbError> {
        let q = Ql::new("Upload.create({ upload_id: ")
            .str(u.upload_id)
            .raw(", uploader: ")
            .actor(u.uploader)
            .raw(", target: ")
            .str(u.target)
            .raw(", local: ")
            .bool(u.local)
            .raw(", doc: ")
            .str(u.doc)
            .raw(", state: ")
            .str(STORING)
            .raw(", bytes: ")
            .int(to_i64(u.bytes))
            .raw(", sweep_at: ")
            .int(u.sweep_at)
            .raw(", created_at: ")
            .int(u.created_at)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Move upload `upload_id` from state `from` to `to`. Whether it was in
    /// state `from`.
    pub async fn set_state(&self, upload_id: &str, from: &str, to: &str) -> Result<bool, DbError> {
        let q = upload(upload_id)
            .raw(" && .state == ")
            .str(from)
            .raw(").update({ state: ")
            .str(to)
            .raw(" })");
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Delete upload `upload_id`'s row.
    pub async fn delete_upload(&self, upload_id: &str) -> Result<(), DbError> {
        let q = upload(upload_id).raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Create a `MediaObject` row: from then on it is served.
    pub async fn create_object(&self, o: &MediaObject) -> Result<(), DbError> {
        let q = Ql::new("MediaObject.create({ token: ")
            .str(&o.token)
            .raw(", upload_id: ")
            .str(&o.upload_id)
            .raw(", role: ")
            .str(&o.role)
            .raw(", object_key: ")
            .str(&o.object_key)
            .raw(", mime: ")
            .str(&o.mime)
            .raw(", size: ")
            .int(o.size)
            .raw(", filename: ")
            .str(&o.filename)
            .raw(", name: ")
            .str(&o.name)
            .raw(", hash: ")
            .str(&o.hash)
            .raw(" })");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// The object whose capability token is `token`.
    pub async fn object(&self, token: &str) -> Result<Option<MediaObject>, DbError> {
        let q = Ql::new("MediaObject.filter(.token == ").str(token).raw(")");
        Ok(self
            .db
            .fetch::<MediaObject>(&q)
            .await?
            .pop()
            .map(|r| r.data))
    }

    /// Delete the object whose capability token is `token`: from then on it
    /// is not served.
    pub async fn delete_object(&self, token: &str) -> Result<(), DbError> {
        let q = Ql::new("MediaObject.filter(.token == ")
            .str(token)
            .raw(").delete()");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Make every upload of `from` (a guest, §4.8.1) `to`'s: the upgrade's
    /// re-keying (docs/decisions/0032). Idempotent: each row is written
    /// with a filter that still names `from`.
    pub async fn move_uploads(&self, from: &str, to: &str) -> Result<(), DbError> {
        let read = Ql::new("Upload.filter(.uploader == ")
            .str(from)
            .raw(").limit(")
            .uint(MOVE_BATCH)
            .raw(")");
        loop {
            let rows = self.db.fetch::<UploadId>(&read).await?;
            if rows.is_empty() {
                return Ok(());
            }
            for row in rows {
                let q = upload(&row.data.upload_id)
                    .raw(" && .uploader == ")
                    .str(from)
                    .raw(").update({ uploader: ")
                    .actor(to)
                    .raw(" })");
                self.db.write_one_object(&q).await?;
            }
        }
    }

    /// Fold `from`'s usage (a guest's, §4.8.1) into `to`'s: the upgrade's
    /// re-keying (docs/decisions/0032). Where `to` has no row (always, in
    /// a claim), `from`'s is renamed. Otherwise its bytes are charged to
    /// `to` past any quota, then its row is emptied if it still holds
    /// them (set to 0, then deleted); a row changed meanwhile has the
    /// charge taken back and is tried again. A crash between the charge
    /// and emptying the row charges the bytes twice on the rerun: an
    /// over-count, never an under-count, as for an upload (decision 0029).
    pub async fn move_usage(&self, from: &str, to: &str) -> Result<(), DbError> {
        for _ in 0..USAGE_ATTEMPTS {
            let Some(bytes) = self.usage(from).await? else {
                return Ok(());
            };
            let rename = usage_of(from)
                .raw(").update({ owner: ")
                .actor(to)
                .raw(" })");
            match self.db.write_one_object(&rename).await {
                Ok(_) => return Ok(()),
                Err(DbError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            let amount = u64::try_from(bytes).unwrap_or(0);
            self.charge(to, amount, u64::MAX).await?;
            if self.swap_usage(from, Some(bytes), 0).await? {
                let q = usage_of(from).raw(" && .bytes == 0).delete()");
                return self.db.write_one_object(&q).await.map(|_| ());
            }
            self.credit(to, amount).await?;
        }
        Err(DbError::Contended("media usage".to_owned()))
    }
}
