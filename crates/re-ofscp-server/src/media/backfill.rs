//! Making rows from media PR 1 whole (docs/decisions/0029 *Upgrading from
//! PR 1 data*).
//!
//! The first media PR wrote `Upload` rows without `claims`, and a reaction
//! `image` could already be one of this provider's attachment URLs. Such a
//! row cannot be read as an [`UploadRow`], and no filter on `claims`
//! matches it (rhypedb never matches an absent field, whatever the
//! comparison, `== null` included), so it could be neither claimed nor
//! swept, and the sweeper's pass would stop at it. Nor do those reactions
//! have the `UploadUse` rows that keep their images: once their uploads
//! came due, the sweeper would remove them.
//!
//! [`Media::backfill`] mends both, in an order that a crash at any point
//! leaves to the next run:
//! 1. Every `Upload` row is read, by ranges of `upload_id`, for those
//!    lacking `claims`. With none, it is done.
//! 2. Each reaction with an image that names one of those uploads, and
//!    that would hold it by the rule of a new reaction's claim
//!    ([`hosted::reaction_upload_of`]), gets that claim's use row
//!    ([`MediaRows::upsert_use`](super::rows::MediaRows)): created, or
//!    refreshed if it exists, never duplicated.
//! 3. Only then does each of those uploads get `claims` = 0, re-read
//!    first, and left alone if it has `claims` by then.
//!
//! An upload with `claims` is never seen by step 2 again, and step 3 comes
//! after step 2 is complete, so every upload has its reactions' uses
//! before anything can claim it, release it or sweep it.
//!
//! **Its guard.** Since no filter can say "`claims` is absent", step 3's
//! write is guarded on the `state` and `sweep_at` it re-read instead (and
//! re-read and tried again if they moved). What could still slip between
//! its read and its write is only a bump of `claims` by a claim, and no
//! claim of such an upload runs meanwhile: in this process every claim,
//! release and sweeper pass waits for the backfill ([`Media::ready`]), and
//! the provider runs as one process (decision 0028).
//!
//! **Its cost.** Step 1 reads every `Upload` row on every start. That is
//! what keeps it right after a rollback to PR 1 and back; once no
//! deployment can go back to PR 1, the backfill can be retired.

use std::collections::HashSet;

use ofscp_core::Actor;
use serde::Deserialize;

use super::Media;
use super::hosted;
use super::refs::Holder;
use super::rows::UploadRow;
use crate::db::key_range::Ranges;
use crate::db::{Db, DbError, Ql};

/// Rows read per query.
const PAGE: usize = 200;

/// Tries at step 3's write on a row others write meanwhile.
const ATTEMPTS: usize = 16;

/// What one [`Media::backfill`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backfilled {
    /// Reactions whose image's use row was written.
    pub reactions: usize,
    /// Uploads given `claims` = 0.
    pub uploads: usize,
}

/// An `Upload` row, whether or not it has `claims`: [`UploadRow`] as media
/// PR 1 may have written it.
#[derive(Debug, Deserialize)]
struct AnyUpload {
    upload_id: String,
    uploader: String,
    local: bool,
    doc: String,
    state: String,
    bytes: i64,
    sweep_at: i64,
    #[serde(default)]
    claims: Option<i64>,
    #[serde(default)]
    removal_failures: Option<i64>,
}

impl AnyUpload {
    /// As an [`UploadRow`] with `claims` = 0: what step 3 makes it.
    fn with_no_claims(self) -> UploadRow {
        UploadRow {
            upload_id: self.upload_id,
            uploader: self.uploader,
            local: self.local,
            doc: self.doc,
            state: self.state,
            bytes: self.bytes,
            sweep_at: self.sweep_at,
            claims: 0,
            removal_failures: self.removal_failures,
        }
    }
}

/// Whether an `Upload` row has `claims`.
#[derive(Debug, Deserialize)]
struct ClaimsOf {
    upload_id: String,
    #[serde(default)]
    claims: Option<i64>,
}

/// A reaction with an image.
#[derive(Debug, Deserialize)]
struct ImageReaction {
    reaction_id: String,
    /// Its channel log: the scope of its use rows.
    channel_id: String,
    author: String,
    image: String,
}

impl Media {
    /// Wait until [`Media::backfill`] has run in this process, running it
    /// if no one is. A failure is returned to this caller, and the next
    /// caller tries again.
    pub async fn ready(&self) -> Result<(), DbError> {
        self.backfilled
            .get_or_try_init(|| async {
                let done = self.backfill().await?;
                if done != Backfilled::default() {
                    tracing::info!(
                        uploads = done.uploads,
                        reactions = done.reactions,
                        "made uploads from media PR 1 whole"
                    );
                }
                Ok(())
            })
            .await
            .map(|_| ())
    }

    /// Mend rows written by media PR 1 (see the module docs). Idempotent:
    /// once it has finished, another run only reads.
    pub async fn backfill(&self) -> Result<Backfilled, DbError> {
        let db = self.rows.db();
        let lacking = lacking_claims(db).await?;
        if lacking.is_empty() {
            return Ok(Backfilled::default());
        }
        let reactions = self.reference_reaction_images(&lacking).await?;
        let mut uploads = 0;
        for upload_id in &lacking {
            if set_claims(db, upload_id).await? {
                uploads += 1;
            }
        }
        Ok(Backfilled { reactions, uploads })
    }

    /// Step 2: the use row of every reaction whose image is one of
    /// `lacking`, still lacking `claims`, that the reaction would hold.
    /// How many.
    async fn reference_reaction_images(&self, lacking: &HashSet<String>) -> Result<usize, DbError> {
        let db = self.rows.db();
        let now = self.now();
        let mut written = 0;
        let mut ranges = Ranges::new(PAGE);
        while let Some(page) = ranges
            .next(
                |r: &ImageReaction| r.reaction_id.as_str(),
                |after, through, limit| image_reactions(db, after, through, limit),
            )
            .await?
        {
            for r in page {
                let Some(upload_id) = self.file_upload_id(&r.image).await? else {
                    continue;
                };
                if !lacking.contains(&upload_id) {
                    continue;
                }
                let Some(row) = upload(db, &upload_id).await? else {
                    continue;
                };
                if row.claims.is_some() {
                    continue;
                }
                let Ok(author) = Actor::parse_canonical(&r.author) else {
                    continue;
                };
                let row = row.with_no_claims();
                if hosted::reaction_upload_of(&row, &author, &r.image).is_none() {
                    continue;
                }
                let holder = Holder::Reaction {
                    id: &r.reaction_id,
                    scope: &r.channel_id,
                };
                self.rows.upsert_use(&upload_id, holder, now).await?;
                written += 1;
            }
        }
        Ok(written)
    }
}

/// Step 1: the ids of every `Upload` row lacking `claims`, read by ranges
/// of `upload_id`.
async fn lacking_claims(db: &Db) -> Result<HashSet<String>, DbError> {
    let mut lacking = HashSet::new();
    let mut ranges = Ranges::new(PAGE);
    while let Some(page) = ranges
        .next(
            |r: &ClaimsOf| r.upload_id.as_str(),
            |after, through, limit| uploads(db, after, through, limit),
        )
        .await?
    {
        lacking.extend(
            page.into_iter()
                .filter(|r| r.claims.is_none())
                .map(|r| r.upload_id),
        );
    }
    Ok(lacking)
}

/// Up to `limit` `Upload` rows, by ranges of `upload_id`.
async fn uploads(
    db: &Db,
    after: String,
    through: Option<String>,
    limit: u64,
) -> Result<Vec<ClaimsOf>, DbError> {
    let q = Ql::new("Upload.filter(.upload_id > ").str(&after);
    let q = match through {
        Some(t) => q.raw(" && .upload_id <= ").str(&t),
        None => q,
    };
    let q = q.raw(").limit(").uint(limit).raw(")");
    Ok(db
        .fetch::<ClaimsOf>(&q)
        .await?
        .into_iter()
        .map(|r| r.data)
        .collect())
}

/// Up to `limit` reactions with an image, by ranges of `reaction_id`.
async fn image_reactions(
    db: &Db,
    after: String,
    through: Option<String>,
    limit: u64,
) -> Result<Vec<ImageReaction>, DbError> {
    let q = Ql::new("Reaction.filter(.image != \"\" && .reaction_id > ").str(&after);
    let q = match through {
        Some(t) => q.raw(" && .reaction_id <= ").str(&t),
        None => q,
    };
    let q = q.raw(").limit(").uint(limit).raw(")");
    Ok(db
        .fetch::<ImageReaction>(&q)
        .await?
        .into_iter()
        .map(|r| r.data)
        .collect())
}

/// Upload `upload_id`'s row, with or without `claims`.
async fn upload(db: &Db, upload_id: &str) -> Result<Option<AnyUpload>, DbError> {
    let q = Ql::new("Upload.filter(.upload_id == ")
        .str(upload_id)
        .raw(")");
    Ok(db.fetch::<AnyUpload>(&q).await?.pop().map(|r| r.data))
}

/// Step 3 for upload `upload_id`: `claims` = 0 if it still lacks it (see
/// the module docs for the guard). Whether it was written.
async fn set_claims(db: &Db, upload_id: &str) -> Result<bool, DbError> {
    for _ in 0..ATTEMPTS {
        let Some(row) = upload(db, upload_id).await? else {
            return Ok(false);
        };
        if row.claims.is_some() {
            return Ok(false);
        }
        let q = Ql::new("Upload.filter(.upload_id == ")
            .str(upload_id)
            .raw(" && .state == ")
            .str(&row.state)
            .raw(" && .sweep_at == ")
            .int(row.sweep_at)
            .raw(").update({ claims: 0 })");
        if !db.write_one_object(&q).await?.into_objects().is_empty() {
            return Ok(true);
        }
    }
    Err(DbError::Contended(format!("upload {upload_id}: backfill")))
}
