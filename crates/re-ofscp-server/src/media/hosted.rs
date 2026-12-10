//! Uploads as attachments, avatars and reaction images (§5.8, §6.3, §7.1;
//! docs/decisions/0029 *Attachments in messages, avatars, reactions*):
//! finding an upload by its id or its URL, and [`HostedUploads`], the
//! messages' view of them.
//!
//! Nothing here fetches a URL: an image this provider does not host is
//! only ever a string (§5.8 SHOULD NOT fetch; §6.3).

use std::sync::Arc;

use percent_encoding::percent_decode_str;
use url::Url;

use ofscp_core::Actor;
use ofscp_core::wire::Attachment;

use super::refs::Holder;
use super::rows::{self, UploadRow};
use super::token;
use super::{Media, PROVIDER_OWNER};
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
    /// would serve, whether or not it names an upload's file, however it
    /// is written. The origin is compared parsed (scheme, host in any case
    /// and with or without a trailing dot, effective port; any userinfo is
    /// ignored), and the path percent-decoded, so that no other spelling of
    /// an upload's URL ([`Self::file_upload_id`] takes only the one this
    /// provider issued) passes for a URL not hosted here.
    pub fn serves(&self, url: &str) -> bool {
        under(&self.base_url, url)
    }

    /// The id of the upload whose file this provider serves at `url`, if
    /// any, read from its `MediaObject` alone (no `Upload` row). The
    /// caller still checks that the upload's own record names `url`, so
    /// only the URL this provider issued names an upload; whether some
    /// other spelling is on its media origin is [`Self::serves`].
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

/// Whether `url`, however it is written, is on the origin of `base` and
/// under its path ([`Media::serves`]).
fn under(base: &Url, url: &str) -> bool {
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    let host = |u: &Url| {
        u.host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    };
    if u.scheme() != base.scheme()
        || host(&u).is_none()
        || host(&u) != host(base)
        || u.port_or_known_default() != base.port_or_known_default()
    {
        return false;
    }
    // Repeated slashes are folded, as a front proxy that merges them would
    // serve `//media/…` as `/media/…`: reading too much as ours only
    // refuses an avatar, never accepts one it should not.
    let path = percent_decode_str(u.path())
        .decode_utf8_lossy()
        .into_owned();
    folded_slashes(&path).starts_with(&folded_slashes(base.path()))
}

/// `path` with each run of `/` made one.
fn folded_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if !(c == '/' && out.ends_with('/')) {
            out.push(c);
        }
    }
    out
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
/// record cannot be read, which no code path writes. An upload the
/// provider owns itself ([`PROVIDER_OWNER`]) is no account's, so it is no
/// attachment, avatar or reaction image anyone may use: `None`, quietly.
fn hosted_from(row: &UploadRow) -> Option<HostedUpload> {
    if row.uploader == PROVIDER_OWNER {
        return None;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://social.example/media/").unwrap()
    }

    #[test]
    fn every_spelling_of_a_media_url_is_under_the_base() {
        for url in [
            "https://social.example/media/tok/a.png",
            "https://SOCIAL.EXAMPLE/media/tok/a.png",
            "https://social.example:443/media/tok/a.png",
            "HTTPS://social.example/media/tok/a.png",
            " https://social.example/media/tok/a.png",
            "https://social.example/media/to\tk/a.png",
            "https://social.example./media/tok/a.png",
            "https://alice@social.example/media/tok/a.png",
            "https://social.example/%6Dedia/tok/a.png",
            "https://social.example/x/../media/tok/a.png",
            "https://social.example/media/tok/a.png?x#y",
            "https://social.example//media/tok/a.png",
            "https://social.example/media//tok/a.png",
        ] {
            assert!(under(&base(), url), "{url}");
        }
    }

    #[test]
    fn other_origins_and_paths_are_not_under_the_base() {
        for url in [
            "https://other.example/media/tok/a.png",
            "https://social.example:8443/media/tok/a.png",
            "http://social.example/media/tok/a.png",
            "https://social.example/mediax/tok/a.png",
            "https://social.example/MEDIA/tok/a.png",
            "https://social.example/",
            "not a url",
        ] {
            assert!(!under(&base(), url), "{url}");
        }
    }
}
