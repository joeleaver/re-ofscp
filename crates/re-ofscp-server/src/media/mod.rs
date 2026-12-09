//! Media (§5.8): uploads, the capability URLs that serve them, and their
//! storage. See docs/decisions/0029.
//!
//! * [`config`]: the `MEDIA_*` settings.
//! * [`store`] and [`s3`]: where the bytes live.
//! * [`rows`]: the uploads' records in rhypedb.
//! * [`sniff`] and [`form`]: what an upload is.
//! * [`probe`], [`thumbnail`] and [`poster`]: what its bytes show, and the
//!   thumbnails made from them.
//! * [`upload`]: storing one ([`Media::upload`]).
//! * [`routes`] and [`serve`]: `POST /api/media` and the attachment `GET`.
//! * [`token`]: capability URLs.
//! * [`hosted`]: uploads as attachments, avatars and reaction images.
//! * [`refs`], [`holders`], [`sweep`] and [`due`]: the references that hold an
//!   upload, and the sweeper that removes one nothing holds.
//! * [`recount`]: the background task that corrects usage that drifted
//!   from the uploads.
//! * [`backfill`]: making rows from media PR 1 whole before anything reads
//!   them as references.

pub mod backfill;
pub mod config;
pub mod due;
pub mod form;
pub mod holders;
pub mod hosted;
pub mod poster;
pub mod probe;
pub mod ready;
pub mod recount;
pub mod refs;
pub mod routes;
pub mod rows;
pub mod s3;
pub mod serve;
pub mod sniff;
pub mod store;
pub mod sweep;
pub mod thumbnail;
pub mod token;
pub mod upload;

pub use hosted::{AvatarRefusal, HostedUploads};
pub use refs::{Claim, Holder};

use std::sync::Arc;

use re_ofscp_types::Authority;
use url::Url;

use self::config::MediaConfig;
use self::poster::PosterDecoder;
use self::ready::Readiness;
use self::recount::Recount;
use self::rows::MediaRows;
use self::store::ObjectStore;
use crate::db::Db;
use crate::signing::Clock;

/// How long a local upload nothing references stays usable (§5.8
/// *Revocation*: at least 24 hours).
pub const PENDING_SECS: i64 = 24 * 60 * 60;

/// Bytes of form overhead (boundaries, part headers, small parts) allowed
/// in an upload body beyond its file and thumbnail.
pub const FORM_OVERHEAD: usize = 64 * 1024;

/// The provider's media: uploads into an object store, records in rhypedb.
pub struct Media {
    home: Authority,
    base_url: Url,
    max_upload_bytes: usize,
    user_quota_bytes: usize,
    store: Arc<dyn ObjectStore>,
    rows: MediaRows,
    clock: Arc<dyn Clock>,
    recount: Recount,
    /// Whether [`Media::backfill`] has run in this process (`ready.rs`).
    readiness: Readiness,
    /// Bounds the probes and thumbnails running at once (`probe.rs`).
    probing: Arc<tokio::sync::Semaphore>,
    /// Makes videos' poster frames; none are made without one.
    poster: Option<Arc<dyn PosterDecoder>>,
}

impl std::fmt::Debug for Media {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Media")
            .field("home", &self.home)
            .field("base_url", &self.base_url.as_str())
            .field("max_upload_bytes", &self.max_upload_bytes)
            .finish_non_exhaustive()
    }
}

impl Media {
    /// Media for the provider `home`, as `config` sets it up, with bytes in
    /// `store`, rows in `db`, and videos' poster frames from `poster`.
    pub fn new(
        home: Authority,
        config: &MediaConfig,
        store: Arc<dyn ObjectStore>,
        db: Arc<Db>,
        clock: Arc<dyn Clock>,
        poster: Option<Arc<dyn PosterDecoder>>,
    ) -> Self {
        Self {
            home,
            base_url: config.base_url.clone(),
            max_upload_bytes: config.max_upload_bytes,
            user_quota_bytes: config.user_quota_bytes,
            store,
            rows: MediaRows::new(db),
            clock,
            recount: Recount::default(),
            readiness: Readiness::default(),
            probing: Arc::new(tokio::sync::Semaphore::new(probe::PROBES_AT_ONCE)),
            poster,
        }
    }

    /// The largest file (and thumbnail) accepted: discovery's
    /// `maxUploadBytes` (§3.1).
    pub fn max_upload_bytes(&self) -> usize {
        self.max_upload_bytes
    }

    /// The largest `POST /api/media` body: a file and a thumbnail at the
    /// limit, plus the form around them.
    pub fn max_body_bytes(&self) -> usize {
        self.max_upload_bytes
            .saturating_mul(2)
            .saturating_add(FORM_OVERHEAD)
    }

    /// The URL serving the object with capability `token` and URL name
    /// `name`.
    pub fn url(&self, token: &str, name: &str) -> String {
        format!("{}{token}/{name}", self.base_url)
    }

    /// The records.
    pub fn rows(&self) -> &MediaRows {
        &self.rows
    }

    /// The object store.
    pub fn store(&self) -> &Arc<dyn ObjectStore> {
        &self.store
    }
}
