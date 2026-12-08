//! Uploads as attachments, avatars and reaction images (§5.8, §6.3, §7.1;
//! docs/decisions/0029 *Attachments in messages, avatars, reactions*):
//! finding an upload by its id or its URL, and [`HostedUploads`], the
//! messages' view of them.
//!
//! Nothing here fetches a URL: an image this provider does not host is
//! only ever a string (§5.8 SHOULD NOT fetch; §6.3).

use std::sync::Arc;

use ofscp_core::Actor;
use ofscp_core::wire::Attachment;

use super::Media;
use super::refs::Holder;
use super::rows::{self, UploadRow};
use super::token;
use crate::db::DbError;
use crate::messages::uploads::{
    ClaimFuture, DoneFuture, HostedFuture, HostedUpload, ImageFuture, Uploads,
};

/// Why an avatar URL is refused (`400`, §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AvatarRefusal {
    /// Not one of this provider's attachment URLs: it never fetches a
    /// remote avatar.
    #[error(
        "avatar must be the url of an image you uploaded to this provider with POST /api/media"
    )]
    NotHosted,
    /// One of its URLs, but of someone else's upload, a remote upload, a
    /// thumbnail, or an upload being removed.
    #[error("avatar must be the url of a local upload of yours on this provider")]
    NotYours,
    /// An upload whose `mime` is not `image/*`.
    #[error("avatar must be an image (an upload whose mime is image/*)")]
    NotImage,
}

impl Media {
    /// Upload `upload_id` as a hosted upload, if this provider issued it.
    pub async fn hosted(&self, upload_id: &str) -> Result<Option<HostedUpload>, DbError> {
        // Rows from before `claims` are made whole first (`backfill.rs`).
        self.ready().await?;
        match self.rows.upload_row(upload_id).await? {
            Some(row) => Ok(hosted_from(&row)),
            None => Ok(None),
        }
    }

    /// The upload whose file this provider serves at `url`, if any. A
    /// thumbnail's URL names none, nor does a URL on any other origin.
    pub async fn hosted_url(&self, url: &str) -> Result<Option<HostedUpload>, DbError> {
        let Some(upload_id) = self.file_upload_id(url).await? else {
            return Ok(None);
        };
        Ok(self
            .hosted(&upload_id)
            .await?
            .filter(|h| h.attachment.url == url))
    }

    /// Whether `url` is on this provider's media origin and path: one it
    /// would have issued, whether or not it names an upload's file.
    pub fn serves(&self, url: &str) -> bool {
        url.starts_with(self.base_url.as_str())
    }

    /// The id of the upload whose file this provider serves at `url`, if
    /// any, read from its `MediaObject` alone (no `Upload` row). The
    /// caller still checks that the upload's own record names `url`.
    pub(super) async fn file_upload_id(&self, url: &str) -> Result<Option<String>, DbError> {
        let Some(rest) = url.strip_prefix(self.base_url.as_str()) else {
            return Ok(None);
        };
        let Some((tok, name)) = rest.split_once('/') else {
            return Ok(None);
        };
        if !token::is_token(tok) {
            return Ok(None);
        }
        let Some(object) = self.rows.object(tok).await? else {
            return Ok(None);
        };
        if object.role != rows::ROLE_FILE || object.name != name {
            return Ok(None);
        }
        Ok(Some(object.upload_id))
    }

    /// The upload `caller` may set as their avatar at `url` (§6.3): one of
    /// this provider's attachment URLs, of a live local upload by `caller`
    /// whose `mime` is `image/*`.
    pub async fn avatar_upload(
        &self,
        caller: &Actor,
        url: &str,
    ) -> Result<Result<String, AvatarRefusal>, DbError> {
        let Some(up) = self.hosted_url(url).await? else {
            return Ok(Err(AvatarRefusal::NotHosted));
        };
        if up.uploader != *caller || !up.local_target || !up.complete {
            return Ok(Err(AvatarRefusal::NotYours));
        }
        if !up.attachment.mime.starts_with("image/") {
            return Ok(Err(AvatarRefusal::NotImage));
        }
        Ok(Ok(up.attachment.id.as_str().to_owned()))
    }

    /// The upload a reaction by `author` with image `url` references: a
    /// live local upload of `author`'s served at `url` (§5.8 *Revocation*:
    /// someone else's upload is not referenced). A remote upload is kept
    /// whatever references it, so a reaction never claims one.
    pub async fn reaction_upload(
        &self,
        author: &Actor,
        url: &str,
    ) -> Result<Option<String>, DbError> {
        Ok(self
            .hosted_url(url)
            .await?
            .filter(|up| references(up, author))
            .map(|up| up.attachment.id.as_str().to_owned()))
    }
}

/// Whether a reaction by `author` references upload `up` it names as its
/// image ([`Media::reaction_upload`]).
fn references(up: &HostedUpload, author: &Actor) -> bool {
    up.uploader == *author && up.local_target && up.complete
}

/// The upload a reaction by `author` with image `url` references, given
/// the row of the upload served at `url` ([`Media::file_upload_id`]): the
/// rule of [`Media::reaction_upload`], for a row read by other means
/// (`backfill.rs`).
pub(super) fn reaction_upload_of(row: &UploadRow, author: &Actor, url: &str) -> Option<String> {
    hosted_from(row)
        .filter(|up| up.attachment.url == url && references(up, author))
        .map(|up| up.attachment.id.as_str().to_owned())
}

/// An `Upload` row as a hosted upload; `None` (and a log line) if its
/// record cannot be read, which no code path writes.
fn hosted_from(row: &UploadRow) -> Option<HostedUpload> {
    let attachment = serde_json::from_str::<Attachment>(&row.doc).ok();
    let uploader = Actor::parse_canonical(&row.uploader).ok();
    match (attachment, uploader) {
        (Some(attachment), Some(uploader)) => Some(HostedUpload {
            uploader,
            local_target: row.local,
            complete: row.state == rows::LIVE,
            attachment,
        }),
        _ => {
            tracing::warn!(upload_id = row.upload_id, "an upload row cannot be read");
            None
        }
    }
}

/// Messages' view of this provider's uploads.
#[derive(Debug, Clone)]
pub struct HostedUploads {
    media: Arc<Media>,
}

impl HostedUploads {
    /// The uploads of `media`.
    pub fn new(media: Arc<Media>) -> Self {
        Self { media }
    }
}

impl Uploads for HostedUploads {
    fn hosted<'a>(&'a self, id: &'a str) -> HostedFuture<'a> {
        Box::pin(self.media.hosted(id))
    }

    fn reaction_image<'a>(&'a self, author: &'a Actor, url: &'a str) -> ImageFuture<'a> {
        Box::pin(self.media.reaction_upload(author, url))
    }

    fn claim<'a>(&'a self, ids: &'a [String], holder: Holder<'a>) -> ClaimFuture<'a> {
        Box::pin(self.media.claim(ids, holder))
    }

    fn release_holder<'a>(
        &'a self,
        holder: Holder<'a>,
        keep: &'a [String],
        at: i64,
    ) -> DoneFuture<'a> {
        Box::pin(self.media.release_holder(holder, keep, at))
    }

    fn release_scope<'a>(&'a self, scope: &'a str, at: i64) -> DoneFuture<'a> {
        Box::pin(self.media.release_scope(scope, at))
    }
}
