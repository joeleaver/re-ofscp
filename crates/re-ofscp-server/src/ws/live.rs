//! Live delivery of channel events with access checked at publish time
//! (§7.1, §11.3; decision 0010 "The window between a commit and its
//! hold").
//!
//! A subscription that a just-committed change revoked stays registered
//! until the group follower holds and re-checks it. Publishing through
//! [`super::Hub::publish`] would deliver to it in that window.
//! [`Hub::publish_to_readers`] instead reads the channel's group, channel
//! and the subscribers' memberships afresh, after the event's own commit,
//! and delivers only to those who can read the channel now. Any change
//! committed before that read is therefore seen, whether or not its
//! follower has run. If the read fails, the event goes to no subscriber
//! (fail closed); they backfill through history.
//!
//! Every channel-event publisher uses it: message events through
//! [`HubFanout`] (decision 0017, which publishes under the channel's
//! lock) and `member.updated` (`super::members`, decision 0020). The
//! latter also goes only to those the member list is shown to (§5.7,
//! lost-conn/ofscp#46): reading a channel is not enough to learn of the
//! group's members ([`Scope`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, Weak};

use re_ofscp_types::Actor;

use super::{ConnId, Hub, protocol};
use crate::db::DbError;
use crate::groups::access::{self, ChannelPolicy, GroupPolicy, Standing};
use crate::groups::model::{StoredChannel, StoredGroup};
use crate::groups::{Groups, MAX_CHANNELS_PER_GROUP};
use crate::messages::fanout::{Fanout, FanoutFuture, Live, Origin};

/// [`Fanout`] into a [`Hub`], over the provider's groups.
///
/// The hub owns (through its [`super::Seams`]) the messages that own this,
/// so this holds it weakly, and is attached to it once the hub is built
/// ([`HubFanout::attach`]). Until then, and after the hub is gone, an
/// event goes nowhere; no connection can exist then to miss it.
#[derive(Debug)]
pub struct HubFanout {
    hub: OnceLock<Weak<Hub>>,
    groups: Arc<Groups>,
}

impl HubFanout {
    /// Fan-out checking access against `groups`, attached to no hub yet.
    pub fn new(groups: Arc<Groups>) -> Self {
        Self {
            hub: OnceLock::new(),
            groups,
        }
    }

    /// Deliver through `hub` from now on. A fan-out is attached once; a
    /// later call changes nothing.
    pub fn attach(&self, hub: &Arc<Hub>) {
        if self.hub.set(Arc::downgrade(hub)).is_err() {
            tracing::warn!("live delivery is already attached to a hub; ignoring another");
        }
    }

    async fn deliver_now(
        &self,
        group_id: &str,
        channel_id: &str,
        live: Live,
        origin: Option<&Origin>,
    ) {
        let Some(hub) = self.hub.get().and_then(Weak::upgrade) else {
            return;
        };
        let (kind, data, now) = (live.kind(), live.data(), hub.now());
        let text: Arc<str> = protocol::event(kind, None, data.clone(), now).into();
        let own: Option<(ConnId, Arc<str>)> = origin.map(|o| {
            let t: Arc<str> = protocol::event(kind, Some(&o.correlation_id), data, now).into();
            (o.conn, t)
        });
        hub.publish_to_readers(
            &self.groups,
            group_id,
            channel_id,
            kind,
            &text,
            own.as_ref().map(|(id, t)| (*id, t)),
        )
        .await;
    }
}

impl Hub {
    /// Deliver the already-encoded event `text` (of type `kind`) to the
    /// subscribers of channel `channel_id` in group `group_id` who can read
    /// it now, read afresh from `groups` (decision 0010, "The window
    /// between a commit and its hold"). `own`, when given, is the
    /// connection whose command caused the event and the copy it gets
    /// instead (with its `correlationId`), whether or not it subscribes.
    ///
    /// Every publisher of channel events goes through this rather than
    /// [`Hub::publish`]: message events ([`HubFanout`], decision 0017) and
    /// `member.updated` (decision 0020). If the read fails, the event goes
    /// to no subscriber (fail closed, logged).
    pub async fn publish_to_readers(
        &self,
        groups: &Groups,
        group_id: &str,
        channel_id: &str,
        kind: &str,
        text: &Arc<str>,
        own: Option<(ConnId, &Arc<str>)>,
    ) {
        let subscribers = self.registry().subscribers(channel_id);
        let readers = if subscribers.is_empty() {
            HashSet::new()
        } else {
            match channel_readers(groups, group_id, channel_id, &subscribers).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        channel = channel_id,
                        "access check for live delivery failed; delivering to no subscriber"
                    );
                    HashSet::new()
                }
            }
        };
        // `own` still gets its copy, subscribed or not: its command caused
        // the event, after passing that command's own access checks.
        self.registry()
            .publish_to(channel_id, kind, text, |id| readers.contains(&id), own);
    }

    /// [`Hub::publish_to_readers`] on every active channel of group
    /// `group_id`, for an event about its members (`member.updated`): only
    /// to subscribers the group's members are listed to
    /// ([`Groups::may_list_members`], §5.7). The group and the subscribers'
    /// roles are read once for all its channels, not once per channel. If
    /// a read fails, the event goes to no subscriber (fail closed, logged).
    pub async fn publish_to_group_readers(
        &self,
        groups: &Groups,
        group_id: &str,
        kind: &str,
        text: &Arc<str>,
    ) {
        let store = &groups.store;
        let channels = match store.channels(group_id, MAX_CHANNELS_PER_GROUP).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, group_id, "listing a group's channels for live delivery failed");
                return;
            }
        };
        let subscribed: Vec<(StoredChannel, Vec<(ConnId, Actor)>)> = channels
            .into_iter()
            .map(|c| {
                let subscribers = self.registry().subscribers(&c.id);
                (c, subscribers)
            })
            .filter(|(_, subscribers)| !subscribers.is_empty())
            .collect();
        if subscribed.is_empty() {
            return;
        }
        let views: Vec<Subscribed<'_>> =
            subscribed.iter().map(|(c, s)| (c, s.as_slice())).collect();
        let audience = match store.group(group_id).await {
            Ok(Some(group)) => Audience::read(groups, group, Scope::Members, &views).await,
            // Gone: nobody reads its channels.
            Ok(None) => return,
            Err(e) => Err(e),
        };
        let audience = match audience {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    group_id,
                    "access check for live delivery failed; delivering to no subscriber"
                );
                return;
            }
        };
        for (channel, subscribers) in views {
            let readers = audience.readers(channel, subscribers);
            self.registry()
                .publish_to(&channel.id, kind, text, |id| readers.contains(&id), None);
        }
    }
}

/// Which of `subscribers` can read channel `channel_id` of `group_id` now.
async fn channel_readers(
    groups: &Groups,
    group_id: &str,
    channel_id: &str,
    subscribers: &[(ConnId, Actor)],
) -> Result<HashSet<ConnId>, DbError> {
    let store = &groups.store;
    let (Some(group), Some(channel)) = (
        store.group(group_id).await?,
        store.channel(group_id, channel_id).await?,
    ) else {
        return Ok(HashSet::new());
    };
    let audience =
        Audience::read(groups, group, Scope::Channel, &[(&channel, subscribers)]).await?;
    Ok(audience.readers(&channel, subscribers))
}

/// A channel and its live subscribers.
type Subscribed<'a> = (&'a StoredChannel, &'a [(ConnId, Actor)]);

/// What an event tells about, which decides who may receive it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The channel's own content: anyone who reads the channel.
    Channel,
    /// A member of the group: anyone who reads the channel and whom the
    /// group's members are listed to.
    Members,
}

/// What the publish-time check reads once per event: the group as it is
/// now, and the roles of the subscribers it must look up. The one place
/// that decides who of a channel's subscribers receives it.
struct Audience {
    group: StoredGroup,
    policy: GroupPolicy,
    scope: Scope,
    roles: HashMap<Actor, String>,
}

impl Audience {
    /// Read the roles in `group` of the subscribers of `subscribed`, in one
    /// lookup. Skipped for a channel whose events of this `scope` go to
    /// anyone, and for the owner, whose standing the group itself gives.
    async fn read(
        groups: &Groups,
        group: StoredGroup,
        scope: Scope,
        subscribed: &[Subscribed<'_>],
    ) -> Result<Self, DbError> {
        let mut audience = Self {
            policy: group.policy(),
            group,
            scope,
            roles: HashMap::new(),
        };
        let mut actors: Vec<Actor> = subscribed
            .iter()
            .filter(|(c, _)| !audience.open_to_all(&c.policy()))
            .flat_map(|(_, subscribers)| subscribers.iter().map(|(_, a)| a))
            .filter(|a| **a != audience.group.owner)
            .cloned()
            .collect();
        actors.sort();
        actors.dedup();
        if !actors.is_empty() {
            audience.roles = groups.store.roles_of(&audience.group.id, &actors).await?;
        }
        Ok(audience)
    }

    /// Whether someone of `standing` receives the event on a channel with
    /// this policy.
    fn admits(&self, standing: &Standing, channel: &ChannelPolicy) -> bool {
        let told = match self.scope {
            Scope::Channel => true,
            Scope::Members => Groups::may_list_members(standing, &self.group),
        };
        told && access::can_read_channel(standing, &self.policy, channel)
    }

    /// Whether anyone at all, an outsider included, receives the event on
    /// a channel with this policy.
    fn open_to_all(&self, channel: &ChannelPolicy) -> bool {
        self.admits(&Standing::Outsider, channel)
    }

    /// Which of `subscribers` receive the event on `channel` now.
    fn readers(&self, channel: &StoredChannel, subscribers: &[(ConnId, Actor)]) -> HashSet<ConnId> {
        let policy = channel.policy();
        if self.open_to_all(&policy) {
            // Open to anyone, with no `view`: every subscriber gets it.
            return subscribers.iter().map(|(id, _)| *id).collect();
        }
        subscribers
            .iter()
            .filter(|(_, actor)| {
                let standing = if *actor == self.group.owner {
                    Standing::Owner
                } else {
                    self.roles
                        .get(actor)
                        .map_or(Standing::Outsider, |r| Standing::Member(r.clone()))
                };
                self.admits(&standing, &policy)
            })
            .map(|(id, _)| *id)
            .collect()
    }
}

impl Fanout for HubFanout {
    fn deliver<'a>(
        &'a self,
        group_id: &'a str,
        channel_id: &'a str,
        live: Live,
        origin: Option<&'a Origin>,
    ) -> FanoutFuture<'a> {
        Box::pin(self.deliver_now(group_id, channel_id, live, origin))
    }
}
