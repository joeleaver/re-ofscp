//! Known providers' discovery feeds, fetched in the background
//! (§11.2, §8.6; docs/decisions/0034).
//!
//! Every [`REFRESH_INTERVAL`] the feed of each known provider the
//! federation policy permits is fetched through the SSRF-safe
//! [`OutboundClient`] (security requirement 3): first its discovery
//! document, which must name it and advertise
//! `capabilities.discovery.discoverFeed`, then one page of
//! `GET /api/discover`. Only **pointers** are kept, and only to channels
//! the peer itself hosts:
//!
//! * an item whose channel URI names another provider, whose `provider`
//!   is not the peer, or whose `groupId` is not the channel's own group is
//!   dropped, so no peer can make this provider recommend a third party;
//! * `sample` and `metadata` are dropped: whether a viewer may read a
//!   remote channel is the peer's decision (§11.3), and re-serving its
//!   content would make this feed a second store (§11.2) of untrusted text
//!   (security requirement 8). Clients read the channel live from its home
//!   provider, which applies its own access rule.
//!
//! A peer whose fetch fails keeps its last items until they are
//! [`STALE_AFTER_SECS`] old. A peer denied later, removed by an admin or
//! evicted from the list is left out at once.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt as _;
use re_ofscp_types::Authority;
use re_ofscp_types::wire::DiscoveryDocument;
use re_ofscp_types::wire::Paged;
use serde_json::Value;

use crate::db::DbError;
use crate::follows::request::{ChannelRef, channel_ref, channel_uri};
use crate::outbound::OutboundClient;
use crate::peers::KnownProviders;
use crate::signing::Clock;

/// How often the peers' feeds are fetched.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// How long after startup the first round waits: long enough for the
/// federation policy to load (until it does, no peer is permitted, and a
/// round would fetch nothing for a whole interval).
pub const FIRST_REFRESH_DELAY: Duration = Duration::from_secs(30);

/// Most peers fetched from in one round (the most recently seen first).
pub const MAX_PEERS_PER_ROUND: usize = 100;

/// Most items kept from one peer: one page of its feed.
pub const MAX_ITEMS_PER_PEER: usize = 100;

/// How long a peer's items are kept when its fetches keep failing.
pub const STALE_AFTER_SECS: i64 = 6 * 3600;

/// Most peers fetched from at once.
const FETCH_CONCURRENCY: usize = 4;

/// The discovery document's path (§3.1).
const DISCOVERY_PATH: &str = "/.well-known/ofscp-provider";

/// A channel a peer recommends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteItem {
    /// The peer, which hosts the channel.
    pub provider: Authority,
    /// The channel's canonical object URI.
    pub channel: String,
    /// Its group's canonical object URI.
    pub group: String,
    /// When this provider first saw the peer recommend it (unix seconds):
    /// the feed's sort key.
    pub first_seen: i64,
}

#[derive(Debug, Clone)]
struct Cached {
    items: Vec<RemoteItem>,
    fetched_at: i64,
}

/// Why one peer's feed could not be read.
#[derive(Debug, thiserror::Error)]
enum FetchError {
    #[error("{0}")]
    Outbound(#[from] crate::outbound::OutboundError),
    #[error("{0} answered {1}")]
    Status(&'static str, u16),
    #[error("{0}")]
    Invalid(String),
}

/// The known providers' feeds, cached.
pub struct PeerFeeds {
    client: Arc<OutboundClient>,
    peers: KnownProviders,
    own: Authority,
    clock: Arc<dyn Clock>,
    cache: Mutex<HashMap<Authority, Cached>>,
}

impl std::fmt::Debug for PeerFeeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerFeeds").finish_non_exhaustive()
    }
}

impl PeerFeeds {
    /// Feeds of `peers`, fetched through `client`, for the provider `own`.
    pub fn new(
        client: Arc<OutboundClient>,
        peers: KnownProviders,
        own: Authority,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            client,
            peers,
            own,
            clock,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The items to show now: from peers on the list now (an admin removal
    /// or an eviction takes effect at once, not at the next refresh) that
    /// the policy permits now, fetched within [`STALE_AFTER_SECS`]. Until
    /// the policy has loaded no peer is permitted, so no remote item is
    /// shown, even one fetched before a restart's policy load.
    ///
    /// "At once" is why the list is read on each request rather than kept:
    /// it is at most [`re_ofscp_types::peers::MAX_KNOWN_PROVIDERS`] rows, and the feed is
    /// rate-limited per client address (decision 0034).
    pub async fn items(&self) -> Result<Vec<RemoteItem>, DbError> {
        let listed: HashSet<Authority> = self
            .peers
            .permitted()
            .await?
            .into_iter()
            .map(|p| p.domain)
            .collect();
        let now = self.clock.now().unix_timestamp();
        Ok(self
            .cache()
            .iter()
            .filter(|(peer, c)| now - c.fetched_at < STALE_AFTER_SECS && listed.contains(*peer))
            .flat_map(|(_, c)| c.items.iter().cloned())
            .collect())
    }

    /// Fetch every permitted peer's feed once (at most
    /// [`MAX_PEERS_PER_ROUND`]), and forget peers no longer on the list.
    pub async fn refresh(&self) {
        let mut peers = match self.peers.permitted().await {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "reading known providers for the discovery feed failed");
                return;
            }
        };
        peers.sort_by_key(|p| std::cmp::Reverse(p.last_seen_at));
        peers.truncate(MAX_PEERS_PER_ROUND);
        let listed: Vec<Authority> = peers.into_iter().map(|p| p.domain).collect();
        self.cache().retain(|peer, _| listed.contains(peer));
        futures_util::stream::iter(listed)
            .for_each_concurrent(FETCH_CONCURRENCY, |peer| async move {
                self.refresh_peer(&peer).await;
            })
            .await;
    }

    /// [`Self::refresh`] every [`REFRESH_INTERVAL`], the first after
    /// [`FIRST_REFRESH_DELAY`], until the task is dropped.
    pub async fn refresh_forever(self: Arc<Self>) {
        let start = tokio::time::Instant::now() + FIRST_REFRESH_DELAY;
        let mut tick = tokio::time::interval_at(start, REFRESH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.refresh().await;
        }
    }

    async fn refresh_peer(&self, peer: &Authority) {
        if *peer == self.own {
            return;
        }
        match self.fetch(peer).await {
            Ok(fresh) => {
                let now = self.clock.now().unix_timestamp();
                let mut cache = self.cache();
                let before: HashMap<&str, i64> = cache
                    .get(peer)
                    .map(|c| {
                        c.items
                            .iter()
                            .map(|i| (i.channel.as_str(), i.first_seen))
                            .collect()
                    })
                    .unwrap_or_default();
                let items: Vec<RemoteItem> = fresh
                    .into_iter()
                    .map(|(channel, group)| RemoteItem {
                        provider: peer.clone(),
                        first_seen: before.get(channel.as_str()).copied().unwrap_or(now),
                        channel,
                        group,
                    })
                    .collect();
                cache.insert(
                    peer.clone(),
                    Cached {
                        items,
                        fetched_at: now,
                    },
                );
            }
            Err(e) => {
                tracing::debug!(peer = %peer, error = %e, "fetching a peer's discovery feed failed");
            }
        }
    }

    /// The `(channel, group)` URIs `peer` recommends that it hosts, or none
    /// when it offers no feed.
    async fn fetch(&self, peer: &Authority) -> Result<Vec<(String, String)>, FetchError> {
        let res = self.client.get(peer, DISCOVERY_PATH).await?;
        if res.status != 200 {
            return Err(FetchError::Status("discovery", res.status.as_u16()));
        }
        let doc: DiscoveryDocument = serde_json::from_slice(&res.body)
            .map_err(|e| FetchError::Invalid(format!("discovery document: {e}")))?;
        // §3.1: a document must name the authority it was fetched from.
        if doc.provider.domain != *peer {
            return Err(FetchError::Invalid(format!(
                "discovery document names {}",
                doc.provider.domain
            )));
        }
        let offers = doc
            .capabilities
            .discovery
            .as_ref()
            .and_then(|d| d.discover_feed)
            .unwrap_or(false);
        if !offers {
            return Ok(Vec::new());
        }
        let path = format!("/api/discover?limit={MAX_ITEMS_PER_PEER}");
        let res = self.client.get(peer, &path).await?;
        if res.status != 200 {
            return Err(FetchError::Status("discover", res.status.as_u16()));
        }
        let page: Paged<Value> = serde_json::from_slice(&res.body)
            .map_err(|e| FetchError::Invalid(format!("discover response: {e}")))?;
        Ok(own_items(peer, &self.own, page.items))
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<Authority, Cached>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The `(channel, group)` URIs of the items in `items` that point at a
/// channel `peer` hosts, deduplicated, at most [`MAX_ITEMS_PER_PEER`].
/// Anything malformed, or pointing elsewhere, is dropped.
pub(crate) fn own_items(
    peer: &Authority,
    own: &Authority,
    items: Vec<Value>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for item in items.into_iter().take(MAX_ITEMS_PER_PEER) {
        let Some(pointer) = own_item(peer, own, &item) else {
            continue;
        };
        if !out.iter().any(|(c, _)| *c == pointer.0) {
            out.push(pointer);
        }
    }
    out
}

fn own_item(peer: &Authority, own: &Authority, item: &Value) -> Option<(String, String)> {
    let obj = item.as_object()?;
    let channel = obj.get("channel")?.as_str()?;
    let group = match obj.get("groupId") {
        None | Some(Value::Null) => None,
        Some(Value::String(g)) => Some(g.as_str()),
        Some(_) => return None,
    };
    match obj.get("provider") {
        None | Some(Value::Null) => {}
        Some(Value::String(p)) => {
            if Authority::canonicalize(p).ok()? != *peer {
                return None;
            }
        }
        Some(_) => return None,
    }
    // A bare channel id is the peer's own, in the group `groupId` names
    // (by its id or its URI).
    let (group_id, channel_id) = match channel_ref(channel, own).ok()? {
        ChannelRef::Remote {
            authority,
            group_id,
            channel_id,
        } => {
            if authority != *peer {
                return None;
            }
            (group_id, channel_id)
        }
        // A URI naming this provider is not the peer's channel.
        ChannelRef::Local {
            group_id: Some(_), ..
        } => return None,
        ChannelRef::Local {
            channel_id,
            group_id: None,
        } => (bare_group(peer, group?)?, channel_id),
    };
    if let Some(g) = group
        && bare_group(peer, g)? != group_id
    {
        return None;
    }
    let channel = channel_uri(peer, &group_id, &channel_id);
    let group = format!("https://{peer}/api/groups/{group_id}");
    Some((channel, group))
}

/// The local id of the group `raw` names on `peer`: its id, or its object
/// URI there.
fn bare_group(peer: &Authority, raw: &str) -> Option<String> {
    if let Ok(id) = ofscp_core::LocalId::new(raw) {
        return Some(id.as_str().to_owned());
    }
    let uri = ofscp_core::ObjectUri::canonicalize(raw).ok()?;
    if uri.authority() != peer {
        return None;
    }
    let id = uri.path().strip_prefix("/api/groups/")?;
    ofscp_core::LocalId::new(id)
        .ok()
        .map(|id| id.as_str().to_owned())
}

#[cfg(test)]
#[path = "remote_tests.rs"]
mod tests;
