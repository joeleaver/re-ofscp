//! The discovery feed, `GET /api/discover` (§11.2; docs/decisions/0034).
//!
//! The feed lists **pointers** to discoverable channels:
//!
//! * **Local channels** whose group tier and channel tier are both
//!   `discoverable` and which the viewer, signed or not, can read now under
//!   §11.3 ([`Groups::discoverable_channels`]). Each carries a `sample`: the
//!   channel's newest message that is not deleted, read through the same
//!   history path a client would use, so the same access rule decides it.
//! * **Known providers' channels** ([`remote::PeerFeeds`]), pointers only.
//!
//! **Ranking.** Newest first: a local channel ranks by when it was
//! created, a remote one by when this provider first saw its peer
//! recommend it; ties break by channel URI. The order is total and stable,
//! so §7.2 cursors walk it without gaps or repeats.

pub mod remote;
pub mod routes;

use std::sync::Arc;

use ofscp_core::ObjectRef;
use re_ofscp_types::Authority;
use re_ofscp_types::wire::{DiscoverItem, DiscoverResponse, DiscoverSample, TimelineItem};

use self::remote::PeerFeeds;
use crate::db::DbError;
use crate::follows::request::channel_uri;
use crate::groups::paging::{self, PageQuery, SortKey};
use crate::groups::validate::Invalid;
use crate::groups::{Caller, Groups};
use crate::messages::{MessageError, Messages};
use crate::query::QueryParams;
use crate::ratelimit::{Limited, RateLimiter};

/// The paging scope of the feed's cursors.
const SCOPE: &str = "discover";

/// How many of a channel's newest timeline items are read looking for a
/// sample (reactions and tombstones are skipped).
const SAMPLE_WINDOW: usize = 20;

/// Feed requests one client may make at once, and per minute after that:
/// each reads every candidate channel and up to a page of histories, so an
/// unsigned endpoint needs a bound (decision 0034, "Finding the
/// candidates").
pub const PER_SOURCE_BURST: u32 = 20;
/// See [`PER_SOURCE_BURST`].
pub const PER_SOURCE_PER_MINUTE: u32 = 30;
/// Most clients the limiter tracks at once.
const PER_SOURCE_CLIENTS: usize = 100_000;

/// Why the feed could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum DiscoverError {
    /// A bad paging parameter or cursor: `400`.
    #[error(transparent)]
    Invalid(#[from] Invalid),
    /// The database failed.
    #[error(transparent)]
    Db(#[from] DbError),
}

/// One entry before paging.
#[derive(Debug, Clone)]
enum Entry {
    Local {
        group_id: String,
        channel_id: String,
    },
    Remote(remote::RemoteItem),
}

/// The feed.
pub struct Discover {
    home: Authority,
    groups: Arc<Groups>,
    messages: Arc<Messages>,
    feeds: Arc<PeerFeeds>,
    per_source: RateLimiter,
}

impl std::fmt::Debug for Discover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discover")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl Discover {
    /// The feed of the provider `home`.
    pub fn new(
        home: Authority,
        groups: Arc<Groups>,
        messages: Arc<Messages>,
        feeds: Arc<PeerFeeds>,
    ) -> Self {
        Self {
            home,
            groups,
            messages,
            feeds,
            per_source: RateLimiter::new(
                PER_SOURCE_BURST,
                PER_SOURCE_PER_MINUTE,
                PER_SOURCE_CLIENTS,
            ),
        }
    }

    /// Take one feed request from the client `source` at `now` (unix
    /// seconds), or say when it may ask again.
    pub fn admit(&self, source: &str, now: i64) -> Result<(), Limited> {
        self.per_source.check(source, now)
    }

    /// The known providers' feeds.
    pub fn feeds(&self) -> &Arc<PeerFeeds> {
        &self.feeds
    }

    /// One page of the feed as `caller` may see it.
    pub async fn feed(
        &self,
        caller: &Caller,
        query: &QueryParams,
    ) -> Result<DiscoverResponse, DiscoverError> {
        let query = PageQuery::from_query(query)?;
        let mut entries: Vec<(SortKey, Entry)> = Vec::new();
        for channel in self.groups.discoverable_channels(caller).await? {
            let Some(at) = crate::timefmt::unix(&channel.created_at) else {
                tracing::warn!(channel = %channel.id, "channel has an unreadable creation time");
                continue;
            };
            let id = channel_uri(&self.home, &channel.group_id, &channel.id);
            entries.push((
                SortKey { at, id },
                Entry::Local {
                    group_id: channel.group_id,
                    channel_id: channel.id,
                },
            ));
        }
        for item in self.feeds.items().await? {
            let key = SortKey {
                at: item.first_seen,
                id: item.channel.clone(),
            };
            entries.push((key, Entry::Remote(item)));
        }
        let page = paging::page(SCOPE, entries, &query)?;
        // An entry `item` drops (a local channel that stopped being
        // readable since it was listed, or a malformed pointer) leaves the
        // page short while its cursors still step past it. §7.2 asks for no
        // more than `limit` items, never for exactly that many, and
        // `nextCursor` still says whether more follow, so clients page on.
        let mut items = Vec::with_capacity(page.items.len());
        for entry in page.items {
            if let Some(item) = self.item(caller, entry).await {
                items.push(item);
            }
        }
        Ok(DiscoverResponse {
            items,
            page: page.page,
        })
    }

    /// The wire item for `entry`, or `None` for a local channel `caller`
    /// can no longer read (it changed since the feed was compiled).
    async fn item(&self, caller: &Caller, entry: Entry) -> Option<DiscoverItem> {
        match entry {
            Entry::Local {
                group_id,
                channel_id,
            } => {
                let sample = match self.sample(caller, &group_id, &channel_id).await {
                    Ok(s) => s,
                    Err(MessageError::NotFound(_)) => return None,
                    Err(e) => {
                        tracing::warn!(channel = %channel_id, error = %e, "reading a discovery sample failed");
                        None
                    }
                };
                Some(DiscoverItem {
                    channel: uri_ref(&channel_uri(&self.home, &group_id, &channel_id))?,
                    group_id: uri_ref(&format!("https://{}/api/groups/{group_id}", self.home)),
                    provider: Some(self.home.clone()),
                    sample,
                    metadata: None,
                })
            }
            Entry::Remote(item) => Some(DiscoverItem {
                channel: uri_ref(&item.channel)?,
                group_id: uri_ref(&item.group),
                provider: Some(item.provider),
                sample: None,
                metadata: None,
            }),
        }
    }

    /// The newest live message of a local channel, read as `caller` (the
    /// history path checks §11.3 again), or `None` if there is none.
    async fn sample(
        &self,
        caller: &Caller,
        group_id: &str,
        channel_id: &str,
    ) -> Result<Option<DiscoverSample>, MessageError> {
        let window = QueryParams::parse(Some(&format!("limit={SAMPLE_WINDOW}")));
        let history = self
            .messages
            .history(caller, group_id, channel_id, &window)
            .await?;
        Ok(history.items.into_iter().find_map(|item| match item {
            TimelineItem::Message(m) if m.deleted_at.is_none() => Some(DiscoverSample {
                id: m.id.as_str().to_owned(),
                author: Some(m.author),
                created_at: Some(m.created_at),
                content: m.content,
            }),
            _ => None,
        }))
    }
}

/// `uri` as an object reference (a local id never: every pointer names
/// its provider).
fn uri_ref(uri: &str) -> Option<ObjectRef> {
    match ObjectRef::parse(uri) {
        Ok(r @ ObjectRef::Uri(_)) => Some(r),
        _ => {
            tracing::warn!(uri, "a discovery pointer is not an object URI");
            None
        }
    }
}
