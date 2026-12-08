//! Media rows in rhypedb (`Upload`, `MediaObject`, `MediaUsage` in
//! `schema.rhype`; docs/decisions/0029).

use std::sync::Arc;

use serde::Deserialize;

use crate::db::{Db, DbError, Ql, key_range};

/// Tries at a compare-and-set on a `MediaUsage` row that others write
/// meanwhile.
const USAGE_ATTEMPTS: usize = 16;

/// `Upload.state` while its bytes are being written.
pub const STORING: &str = "storing";
/// `Upload.state` once it can be used and served.
pub const LIVE: &str = "live";
/// `Upload.state` once the sweeper has begun removing it.
pub const REMOVING: &str = "removing";

/// `Upload` rows read per query when summing an account's usage.
const SUM_PAGE: usize = 200;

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

/// An `Upload` row, as the references and the sweeper read it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UploadRow {
    pub upload_id: String,
    pub uploader: String,
    pub local: bool,
    /// The hosted `Attachment`, JSON.
    pub doc: String,
    pub state: String,
    pub bytes: i64,
    pub sweep_at: i64,
    pub claims: i64,
}

/// An upload the sweeper is due to visit ([`MediaRows::due`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Due {
    pub upload_id: String,
    pub sweep_at: i64,
}

#[derive(Debug, Deserialize)]
struct Sized {
    upload_id: String,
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

    /// The database.
    pub fn db(&self) -> &Db {
        &self.db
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
    /// row, in no particular order. The pinned rhypedb has no `order_by`,
    /// so pages by offset over an unordered result can skip a row that is
    /// created or deleted meanwhile; a later sweep reads it
    /// (`media/recount.rs`).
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
    /// their usage should be once nothing is in flight. Read by ranges of
    /// `upload_id`, as a give-back's recount reads them, so each row that
    /// stays put is counted exactly once.
    pub async fn uploaded_bytes(&self, owner: &str) -> Result<i64, DbError> {
        self.stored_bytes(owner).await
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
            .raw(", claims: 0 })");
        self.db.write_one_object(&q).await.map(|_| ())
    }

    /// Move upload `upload_id` from [`STORING`] to [`LIVE`]: from then on
    /// it can be used. A remote upload is never swept once live (§5.8
    /// *Revocation*), so it loses its `sweep_at`. Whether it was storing.
    pub async fn set_live(&self, upload_id: &str, local: bool) -> Result<bool, DbError> {
        let q = upload(upload_id)
            .raw(" && .state == ")
            .str(STORING)
            .raw(").update({ state: ")
            .str(LIVE);
        let q = if local { q } else { q.raw(", sweep_at: 0") };
        self.wrote(q.raw(" })")).await
    }

    /// Move upload `upload_id` from state `from` to [`REMOVING`] if its
    /// `claims` is still `claims`: no claim or release landed since the
    /// caller read it. Whether it moved.
    pub async fn start_removal(
        &self,
        upload_id: &str,
        from: &str,
        claims: i64,
    ) -> Result<bool, DbError> {
        let q = upload(upload_id)
            .raw(" && .state == ")
            .str(from)
            .raw(" && .claims == ")
            .int(claims)
            .raw(").update({ state: ")
            .str(REMOVING)
            .raw(" })");
        self.wrote(q).await
    }

    /// Upload `upload_id`'s row, if it has one.
    pub async fn upload_row(&self, upload_id: &str) -> Result<Option<UploadRow>, DbError> {
        let q = upload(upload_id).raw(")");
        Ok(self.db.fetch::<UploadRow>(&q).await?.pop().map(|r| r.data))
    }

    /// Every upload whose `sweep_at` has come by `now`, oldest `sweep_at`
    /// first (ties by id), read by ranges of `upload_id`: rhypedb has no
    /// ordering, so the sweeper's order is made here, and each due upload
    /// is listed exactly once.
    pub async fn due(&self, now: i64) -> Result<Vec<Due>, DbError> {
        let db = &self.db;
        let mut due = key_range::read_all(
            SUM_PAGE,
            |d: &Due| d.upload_id.as_str(),
            |after, through, limit| async move {
                let q = Ql::new("Upload.filter(.sweep_at > 0 && .sweep_at <= ")
                    .int(now)
                    .raw(" && .upload_id > ")
                    .str(&after);
                let q = match through {
                    Some(t) => q.raw(" && .upload_id <= ").str(&t),
                    None => q,
                };
                let q = q.raw(").limit(").uint(limit).raw(")");
                Ok(db
                    .fetch::<Due>(&q)
                    .await?
                    .into_iter()
                    .map(|r| r.data)
                    .collect())
            },
        )
        .await?;
        due.sort_unstable_by(|a, b| (a.sweep_at, &a.upload_id).cmp(&(b.sweep_at, &b.upload_id)));
        Ok(due)
    }

    /// If upload `upload_id`'s `claims` is still `claims` (and its state
    /// is `state`, when given), bump `claims`, and set `sweep_at` when
    /// given: a claim passes none, a release a `sweep_at`. Whether it was
    /// written.
    pub async fn swap_claims(
        &self,
        upload_id: &str,
        claims: i64,
        state: Option<&str>,
        sweep_at: Option<i64>,
    ) -> Result<bool, DbError> {
        let q = upload(upload_id).raw(" && .claims == ").int(claims);
        let q = match state {
            Some(s) => q.raw(" && .state == ").str(s),
            None => q,
        };
        let q = q.raw(").update({ claims: ").int(claims.saturating_add(1));
        let q = match sweep_at {
            Some(at) => q.raw(", sweep_at: ").int(at),
            None => q,
        };
        self.wrote(q.raw(" })")).await
    }

    /// Set upload `upload_id`'s `sweep_at` if its `claims` is still
    /// `claims`, leaving `claims` as it is: the sweeper's write, which no
    /// claim or release may have overtaken. Whether it was written.
    pub async fn set_sweep_at(
        &self,
        upload_id: &str,
        claims: i64,
        sweep_at: i64,
    ) -> Result<bool, DbError> {
        let q = upload(upload_id)
            .raw(" && .claims == ")
            .int(claims)
            .raw(").update({ sweep_at: ")
            .int(sweep_at)
            .raw(" })");
        self.wrote(q).await
    }

    /// Run a guarded update of one object; whether it wrote it.
    async fn wrote(&self, q: Ql) -> Result<bool, DbError> {
        Ok(!self
            .db
            .write_one_object(&q)
            .await?
            .into_objects()
            .is_empty())
    }

    /// Delete every `MediaObject` row of upload `upload_id`: from then on
    /// none of its URLs is served.
    pub async fn delete_objects_of(&self, upload_id: &str) -> Result<(), DbError> {
        let q = Ql::new("MediaObject.filter(.upload_id == ")
            .str(upload_id)
            .raw(").delete()");
        self.db.execute(&q).await
    }

    /// Delete every `UploadUse` row of upload `upload_id`.
    pub async fn delete_uses_of(&self, upload_id: &str) -> Result<(), DbError> {
        let q = Ql::new("UploadUse.filter(.upload_id == ")
            .str(upload_id)
            .raw(").delete()");
        self.db.execute(&q).await
    }

    /// Set `owner`'s usage to the bytes of their `Upload` rows,
    /// compare-and-set against charges landing meanwhile.
    ///
    /// Every upload creates its row before it charges (`upload.rs`), and
    /// its bytes are given back only by a recount after its row is
    /// deleted, so a recount never misses bytes an upload has charged or
    /// is about to charge: a charge for a row the sum already counted only
    /// makes usage over-count (the safe side) until the next recount.
    pub async fn recount(&self, owner: &str) -> Result<(), DbError> {
        for _ in 0..USAGE_ATTEMPTS {
            let current = self.usage(owner).await?;
            let sum = self.stored_bytes(owner).await?;
            if current == Some(sum) || (current.is_none() && sum == 0) {
                return Ok(());
            }
            if self.swap_usage(owner, current, sum).await? {
                return Ok(());
            }
        }
        Err(DbError::Contended("media usage".to_owned()))
    }

    /// The bytes of every `Upload` row of `owner`, read by ranges of
    /// `upload_id`.
    async fn stored_bytes(&self, owner: &str) -> Result<i64, DbError> {
        let db = &self.db;
        let rows = key_range::read_all(
            SUM_PAGE,
            |r: &Sized| r.upload_id.as_str(),
            |after, through, limit| async move {
                let q = Ql::new("Upload.filter(.uploader == ")
                    .str(owner)
                    .raw(" && .upload_id > ")
                    .str(&after);
                let q = match through {
                    Some(t) => q.raw(" && .upload_id <= ").str(&t),
                    None => q,
                };
                let q = q.raw(").limit(").uint(limit).raw(")");
                Ok(db
                    .fetch::<Sized>(&q)
                    .await?
                    .into_iter()
                    .map(|r| r.data)
                    .collect())
            },
        )
        .await?;
        Ok(rows
            .iter()
            .fold(0i64, |sum, r| sum.saturating_add(r.bytes.max(0))))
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

    /// Charge `to` for the uploads [`MediaRows::move_uploads`] made its,
    /// and let `from` (a guest, §4.8.1) go: the upgrade's re-keying
    /// (docs/decisions/0032). It runs after the uploads move, never
    /// before: each account is recounted from the `Upload` rows it owns
    /// by then, so whatever ran in between (a recount of either account,
    /// an upload undone or swept, a crash before this step), `to` ends up
    /// charged for every upload it owns, past any quota (the bytes are
    /// already stored). Until then `to` is short of the moved bytes, as an
    /// uploader is between its upload's row and its charge (decision
    /// 0029), and a rerun of the step recounts it again; nothing is ever
    /// charged twice. `from`'s row is then deleted if it holds nothing, so
    /// a claim and a merge alike leave the guest no usage. Idempotent.
    pub async fn settle_moved_usage(&self, from: &str, to: &str) -> Result<(), DbError> {
        self.recount(to).await?;
        self.recount(from).await?;
        let q = usage_of(from).raw(" && .bytes == 0).delete()");
        self.db.execute(&q).await
    }
}
