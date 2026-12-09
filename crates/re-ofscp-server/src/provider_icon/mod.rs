//! The operator's icon: discovery's `provider.icon` (§3.1;
//! docs/decisions/0029 *Provider icon*).
//!
//! OFSCP defines no endpoint for it; an admin sets it through the admin
//! API (`admin/routes/provider.rs`) by uploading the image. The image is
//! stored as an upload this provider hosts and owns itself
//! ([`media::PROVIDER_OWNER`]): local, live, with a stable URL and no
//! `expiresAt`, its `mime` an `image/*` its bytes confirm. While the
//! `ProviderIcon` row names it, the `UploadUse` holder `p icon` keeps it
//! from the sweeper (§5.8 *Revocation*: the icon references its upload);
//! changing or removing the icon releases the old upload, which the
//! sweeper then removes.
//!
//! The order follows a group avatar's (`groups/avatar.rs`): store the
//! upload, claim it for `p icon`, ask for a recheck of every other upload
//! the icon has held shortly after (in case the word after the write is
//! lost), write the row if the claim is still fresh, serve it in
//! discovery, then ask for that recheck now. Changes in this process are
//! serialized by one lock, which the first discovery fetch's read of the
//! stored icon also takes.
//!
//! Discovery carries the icon only while this provider stores media and
//! only an `https` URL (§3.1 MUST): a provider whose media origin is plain
//! `http` (local development) keeps the setting but publishes no icon.

pub mod store;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;

use self::store::StoredIcon;
use crate::db::{Db, DbError};
use crate::discovery::{Discovery, PublishError};
use crate::media::form::FilePart;
use crate::media::refs::STALE_SECS;
use crate::media::upload::UploadError;
use crate::media::{Holder, Media, sniff};
use crate::signing::Clock;

/// The `ProviderIcon` row's name, and the id in its holder `p icon`.
pub const SETTING_NAME: &str = "icon";

/// How long after a failed read of the stored icon a discovery fetch waits
/// before trying again: discovery is public, so an unreachable database
/// must not be asked once per fetch.
pub const LOAD_RETRY: Duration = Duration::from_secs(2);

/// Why the icon was not changed.
#[derive(Debug, thiserror::Error)]
pub enum IconError {
    /// This provider stores no media, so it can host no icon.
    #[error("this provider stores no media, so it can have no icon")]
    NoMedia,
    /// The bytes are not a raster image of a type every client draws.
    #[error("the icon must be a PNG, JPEG, GIF, WebP or AVIF image")]
    NotImage,
    /// The upload was removed before it could be claimed: retry.
    #[error("the icon's upload went away before it was set; retry")]
    Vanished,
    /// The claim went stale before the row could be written: retry.
    #[error("setting the icon took too long; retry")]
    Slow,
    /// Storing the upload failed.
    #[error("storing the icon: {0}")]
    Upload(#[from] UploadError),
    /// The database failed.
    #[error("database: {0}")]
    Db(#[from] DbError),
    /// The discovery document could not be serialized.
    #[error("publishing discovery: {0}")]
    Publish(#[from] PublishError),
}

/// The operator's icon.
pub struct ProviderIcon {
    db: Arc<Db>,
    media: Option<Arc<Media>>,
    discovery: Arc<Discovery>,
    clock: Arc<dyn Clock>,
    /// Serializes changes and the first read; holds when that read last
    /// failed.
    lock: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for ProviderIcon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderIcon")
            .field("media", &self.media.is_some())
            .finish_non_exhaustive()
    }
}

/// The URL name of an icon of type `mime` (`image/png` → `icon.png`).
fn file_name(mime: &str) -> String {
    let ext = mime.strip_prefix("image/").unwrap_or("img");
    format!("icon.{ext}")
}

/// Whether `url` is an `https` URL (§3.1: an icon MUST be one).
pub fn is_https(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| u.scheme() == "https")
}

impl ProviderIcon {
    /// The icon stored in `db`, hosted by `media` (none without it), served
    /// in `discovery`.
    pub fn new(
        db: Arc<Db>,
        media: Option<Arc<Media>>,
        discovery: Arc<Discovery>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            db,
            media,
            discovery,
            clock,
            lock: Mutex::new(None),
        }
    }

    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// The media the icon is stored in, if this provider stores media.
    pub fn media(&self) -> Option<&Arc<Media>> {
        self.media.as_ref()
    }

    /// Whether discovery serves `url` as the icon: only while media is
    /// stored, only an `https` URL, and only one the media still serves
    /// (an icon stored before `MEDIA_BASE_URL` changed is not).
    pub fn served(&self, url: &str) -> bool {
        self.media.as_ref().is_some_and(|m| m.serves(url)) && is_https(url)
    }

    /// The stored icon, if any (whether or not discovery serves it).
    pub async fn current(&self) -> Result<Option<StoredIcon>, DbError> {
        store::read(&self.db).await
    }

    /// Serve `url` (if [`Self::served`]) or nothing in discovery.
    fn publish(&self, url: Option<&str>) -> Result<(), PublishError> {
        self.discovery.set_icon(url.filter(|u| self.served(u)))
    }

    /// Read the stored icon and serve it in discovery. Without media there
    /// is nothing to read.
    async fn load(&self) -> Result<(), IconError> {
        let icon = match self.media {
            Some(_) => store::read(&self.db).await?,
            None => None,
        };
        Ok(self.publish(icon.as_ref().map(|i| i.url.as_str()))?)
    }

    /// For the first discovery fetches: read the stored icon unless it has
    /// been read, or a read failed less than [`LOAD_RETRY`] ago. A failure
    /// is logged, and discovery is served without an icon meanwhile. It
    /// never waits: while a change (or another first read) holds the lock,
    /// discovery is served as it is, still `no-cache` until the icon is
    /// known, so a slow database cannot queue discovery behind it.
    pub async fn load_for_discovery(&self) {
        if self.discovery.icon_known() {
            return;
        }
        let Ok(mut failed_at) = self.lock.try_lock() else {
            return;
        };
        if self.discovery.icon_known() {
            return;
        }
        if failed_at.is_some_and(|t| t.elapsed() < LOAD_RETRY) {
            return;
        }
        match self.load().await {
            Ok(()) => *failed_at = None,
            Err(e) => {
                tracing::warn!(error = %e, "reading the provider icon failed; discovery has none for now");
                *failed_at = Some(Instant::now());
            }
        }
    }

    /// After a failed write, which may have committed: serve what is
    /// stored. If that read fails too, discovery keeps what it had, and
    /// the next change or restart reads it again.
    async fn resync(&self) {
        if let Err(e) = self.load().await {
            tracing::warn!(error = %e, "re-reading the provider icon after a failed write failed");
        }
    }

    /// Set the icon to the image `bytes`, sent as type `declared`, by admin
    /// `by` (see the module docs). The caller has bounded `bytes` to the
    /// media's upload limit.
    pub async fn set(
        &self,
        by: &str,
        bytes: bytes::Bytes,
        declared: Option<String>,
    ) -> Result<StoredIcon, IconError> {
        let _guard = self.lock.lock().await;
        let media = self.media.as_ref().ok_or(IconError::NoMedia)?;
        // The raster types a thumbnail may be: what every client draws,
        // confirmed from the bytes (never SVG, which can carry script).
        let mime = sniff::thumbnail_type(&bytes).ok_or(IconError::NotImage)?;
        let file = FilePart {
            bytes,
            declared,
            filename: Some(file_name(mime)),
        };
        let att = media.upload_as_provider(file).await?;
        // `upload` records the sniffed type and never a short-lived URL;
        // checked again here, since discovery depends on both.
        if !att.mime.starts_with("image/") || att.expires_at.is_some() {
            return Err(IconError::NotImage);
        }
        let keep = [att.id.as_str().to_owned()];
        let claim = media
            .claim(&keep, Holder::ProviderIcon)
            .await?
            .ok_or(IconError::Vanished)?;
        let later = self.now().saturating_add(STALE_SECS);
        media
            .release_holder(Holder::ProviderIcon, &keep, later)
            .await?;
        if !claim.fresh(self.now()) {
            return Err(IconError::Slow);
        }
        let icon = StoredIcon {
            upload_id: att.id.as_str().to_owned(),
            url: att.url,
            set_by: by.to_owned(),
            set_at: self.now(),
        };
        if let Err(e) = store::write(&self.db, &icon).await {
            self.resync().await;
            return Err(e.into());
        }
        self.publish(Some(&icon.url))?;
        self.release_now(media, &keep).await;
        Ok(icon)
    }

    /// Remove the icon; the icon it was, if there was one.
    pub async fn remove(&self) -> Result<Option<StoredIcon>, IconError> {
        let _guard = self.lock.lock().await;
        let old = store::read(&self.db).await?;
        if let Some(media) = &self.media {
            let later = self.now().saturating_add(STALE_SECS);
            media
                .release_holder(Holder::ProviderIcon, &[], later)
                .await?;
        }
        if let Err(e) = store::delete(&self.db).await {
            self.resync().await;
            return Err(e.into());
        }
        self.publish(None)?;
        if let Some(media) = &self.media {
            self.release_now(media, &[]).await;
        }
        Ok(old)
    }

    /// Recheck, now, every upload the icon has held but `keep`. Already
    /// asked for shortly after, so a failure only delays the removal.
    async fn release_now(&self, media: &Media, keep: &[String]) {
        if let Err(e) = media
            .release_holder(Holder::ProviderIcon, keep, self.now())
            .await
        {
            tracing::warn!(error = %e, "releasing a former provider icon failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_icon_is_named_for_its_type() {
        assert_eq!(file_name("image/png"), "icon.png");
        assert_eq!(file_name("image/jpeg"), "icon.jpeg");
    }

    #[test]
    fn only_https_urls_are_icons() {
        assert!(is_https("https://social.example/media/t/icon.png"));
        assert!(!is_https("http://social.example/media/t/icon.png"));
        assert!(!is_https("not a url"));
    }

    #[test]
    fn the_console_offers_the_types_the_server_accepts() {
        assert_eq!(re_ofscp_types::provider::ICON_TYPES, sniff::THUMBNAIL_TYPES);
    }
}
