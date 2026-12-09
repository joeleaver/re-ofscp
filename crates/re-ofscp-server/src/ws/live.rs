//! Live delivery of channel events with access checked at publish time
//! (§7.1, §11.3; decision 0010 "The window between a commit and its
//! hold").
//!
//! [`HubFanout`] takes a log's [`LogScope`]: a channel's events go through
//! the checks below; a direct conversation's (docs/decisions/0036) go to
//! the subscribers of its `dmId` topic and to every connection of the
//! participant whose inbox the event is for besides (§7.4 *Real-time*),
//! found through [`DmPairs`] (or, when that read fails, among the actors
//! connected here: `dm_recipient.rs`); a connection that is both gets one
//! copy.
//!
//! A subscription that a just-committed change revoked stays registered
//! until the group follower holds and re-checks it. Publishing through
//! [`super::Hub::publish`] would deliver to it in that window.
//! [`Hub::publish_to_readers`] instead reads the channel's group, channel
//! and the subscribers' memberships afresh, after the event's own commit,
//! and delivers only to those who can read the channel now. Any change
//! committed before that read is therefore seen, whether or not its
//! follower has run.
//!
//! If the read fails or never settles, no subscriber can be judged, so the
//! event goes to none (fail closed), and every connection it might have
//! reached is closed with `1013` ([`Registry::close_missed`]), as the call
//! fan-out does (decision 0028): the client reconnects, subscribes again
//! (checked afresh) and re-reads, rather than miss the event unaware. Only
//! subscriptions made before the event are closed; a later one re-reads
//! after it anyway.
//!
//! Every channel-event publisher uses it: message events through
//! [`HubFanout`] (decision 0017, which publishes under the channel's
//! lock) and `member.updated` (`super::members`, decision 0020). The
//! latter also goes only to those the member list would show that member
//! to (§5.7, lost-conn/ofscp#46): reading a channel is not enough to learn
//! of the group's members ([`Scope`]). A non-member reading a `public` or
//! `discoverable` group's channel is told of the owner, and of a member
//! whose membership visibility admits them (`groups/roster_view.rs`).
//!
//! # The order of the reads
//!
//! There are no multi-object reads, so a check reads the group (its policy
//! and owner) and *then* the subscribers' roles. The order matters:
//!
//! - **Roles last is safe for removals.** A kick, leave or demotion is seen
//!   if it commits any time before the roles are read. Roles first would
//!   admit a member removed between the two reads, and pair an old role
//!   with a newer policy or owner: someone kicked before the group was
//!   opened to members, or a former owner kicked just after handing it on,
//!   would be admitted though they could not read the channel then.
//! - **It can miss a new owner.** An ownership transfer moves the new
//!   owner's standing from their membership row to the group
//!   (`groups/transfer.rs`). Between the group read and the roles read, it
//!   leaves the new owner in neither, and they would miss an event they may
//!   receive. Roles first could miss the former owner instead.
//!
//! - **It can pair old settings with newer roles.** A channel or group
//!   closed between its read and the roles' would still be judged open, and
//!   someone promoted only after it was closed admitted by both.
//!
//! So the order stays, and once the roles are read the group and the
//! channels are read again ([`unchanged`]). If any changed, the whole check
//! (subscribers, channels, group, roles) runs again from the start, at most
//! [`CHECK_ATTEMPTS`] times, after a pause that grows ([`CHECK_BACKOFF`],
//! 75 ms in all). If they changed every time, the event goes to
//! no subscriber: no check can say who may read it (fail closed, logged,
//! and the subscribers closed as above). Every check that decides is thus a
//! complete one over settings that held while the roles were read, and
//! nothing is ever combined across checks.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use futures_util::future::BoxFuture;
use ofscp_core::DmId;
use re_ofscp_types::Actor;

use super::{ConnId, Hub, SubMark, Topics, protocol};
use crate::db::DbError;
use crate::groups::access::{self, ChannelPolicy, GroupPolicy, Standing};
use crate::groups::model::{StoredChannel, StoredGroup};
use crate::groups::{Groups, Listing, MAX_CHANNELS_PER_GROUP, MembershipPrivacy};
use crate::messages::Scope as LogScope;
use crate::messages::fanout::{Fanout, FanoutFuture, Live, Origin};
use crate::ws::protocol::{Close, close};

/// [`Fanout`] into a [`Hub`], over the provider's groups.
///
/// The hub owns (through its [`super::Seams`]) the messages that own this,
/// so this holds it weakly, and is attached to it once the hub is built
/// ([`HubFanout::attach`]). Until then, and after the hub is gone, an
/// event goes nowhere; no connection can exist then to miss it.
pub struct HubFanout {
    hub: OnceLock<Weak<Hub>>,
    groups: Arc<Groups>,
    dms: OnceLock<Weak<dyn DmPairs>>,
}

impl std::fmt::Debug for HubFanout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubFanout").finish_non_exhaustive()
    }
}

/// The participants of the direct conversations this provider holds, for
/// the implicit delivery of `dm.message` to its recipient (§7.4
/// *Real-time*). Implemented by `dms::Dms`.
pub trait DmPairs: Send + Sync {
    /// The two participants recorded for `dm_id`, if any. When this fails
    /// or finds none, the recipient is looked for among the connected
    /// actors instead (`dm_recipient.rs`), so the event is never dropped
    /// for want of the read.
    fn pair<'a>(&'a self, dm_id: &'a DmId) -> BoxFuture<'a, Result<Option<[Actor; 2]>, DbError>>;
}

impl HubFanout {
    /// Fan-out checking access against `groups`, attached to no hub yet.
    pub fn new(groups: Arc<Groups>) -> Self {
        Self {
            hub: OnceLock::new(),
            groups,
            dms: OnceLock::new(),
        }
    }

    /// Deliver each `dm.message` to its recipient through `dms` from now
    /// on, held weakly (`dms` owns the messages that own this). Set once;
    /// a later call changes nothing.
    pub fn attach_dms(&self, dms: &Arc<dyn DmPairs>) {
        if self.dms.set(Arc::downgrade(dms)).is_err() {
            tracing::warn!("DM delivery is already attached; ignoring another");
        }
    }

    /// Whose inbox `live`, an event of conversation `dm_id`, is for: the
    /// participant who is not the message's author (`dm.message`), not the
    /// reacted message's author (`dm.reaction`), not the typist
    /// (`dm.typing`). Of the recorded pair, or, when reading it fails or
    /// finds none, of the actors connected to `hub` (`dm_recipient.rs`):
    /// only a connected recipient can be delivered to anyway.
    async fn recipient(&self, hub: &Hub, dm_id: &DmId, live: &Live) -> Option<Actor> {
        let author = live.dm_actor()?;
        let dms = self.dms.get().and_then(Weak::upgrade)?;
        let pair = dms.pair(dm_id).await;
        super::dm_recipient::recipient(
            hub.registry(),
            hub.local(),
            dm_id,
            author,
            live.kind(),
            pair,
        )
    }

    /// Deliver through `hub` from now on. A fan-out is attached once; a
    /// later call changes nothing.
    pub fn attach(&self, hub: &Arc<Hub>) {
        if self.hub.set(Arc::downgrade(hub)).is_err() {
            tracing::warn!("live delivery is already attached to a hub; ignoring another");
        }
    }

    async fn deliver_now(&self, scope: &LogScope, live: Live, origin: Option<&Origin>) {
        let Some(hub) = self.hub.get().and_then(Weak::upgrade) else {
            return;
        };
        let (kind, data, now) = (live.kind(), live.data(), hub.now());
        let text: Arc<str> = protocol::event(kind, None, data.clone(), now).into();
        let own: Option<(ConnId, Arc<str>)> = origin.map(|o| {
            let t: Arc<str> = protocol::event(kind, Some(&o.correlation_id), data, now).into();
            (o.conn, t)
        });
        let own = own.as_ref().map(|(id, t)| (*id, t));
        match scope {
            LogScope::Channel {
                group_id,
                channel_id,
            } => {
                hub.publish_to_readers(
                    &self.groups,
                    group_id.as_str(),
                    channel_id.as_str(),
                    kind,
                    &text,
                    own,
                )
                .await;
            }
            // A DM log's events go to the subscribers of its `dmId` topic,
            // whose subscribe was participant-checked, and to every
            // connection of the participant whose inbox the event is for
            // (§7.4: implicit delivery), when that inbox is here. One copy
            // per connection.
            LogScope::Dm { dm_id } => match self.recipient(&hub, dm_id, &live).await {
                Some(to) if to.is_local_to(hub.local()) => {
                    hub.registry()
                        .publish_to_and_actor(dm_id.as_str(), kind, &text, &to, own);
                }
                _ => {
                    hub.registry()
                        .publish_to(dm_id.as_str(), kind, &text, |_| true, own);
                }
            },
        }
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
    /// `member.updated` (decision 0020). If the read fails or never
    /// settles, the event goes to no subscriber and those it might have
    /// reached are closed (fail closed, logged; the module docs).
    pub async fn publish_to_readers(
        &self,
        groups: &Groups,
        group_id: &str,
        channel_id: &str,
        kind: &str,
        text: &Arc<str>,
        own: Option<(ConnId, &Arc<str>)>,
    ) {
        let mark = self.registry().mark();
        let readers = match self.channel_readers(groups, group_id, channel_id).await {
            Ok(Some(r)) => Some(r),
            Ok(None) => {
                warn_unsettled(group_id);
                None
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    channel = channel_id,
                    "access check for live delivery failed; closing its subscribers"
                );
                None
            }
        };
        let none = HashSet::new();
        // `own` still gets its copy, subscribed or not: its command caused
        // the event, after passing that command's own access checks.
        self.registry().publish_to(
            channel_id,
            kind,
            text,
            |id| readers.as_ref().unwrap_or(&none).contains(&id),
            own,
        );
        if readers.is_none() {
            let topics = [channel_id.to_owned()];
            let own = own.map(|(id, _)| id);
            self.missed(Topics::These(&topics), kind, mark, |id, _| Some(id) == own);
        }
    }

    /// [`Hub::publish_to_readers`] of an event of type `kind` with `data`
    /// on every active channel of group `group_id`, each with an id of its
    /// own (a connection may subscribe to several, and an event's id must be
    /// unique within a connection, §7.1), for an event about its member
    /// `member` (`member.updated`): only to subscribers the member list
    /// shows `member` to ([`Groups::member_listing`], with `privacy` for a
    /// non-member's view, §5.7). The group and the subscribers' roles are
    /// read once for all its channels, not once per channel.
    ///
    /// If a read fails or never settles, the event goes to no subscriber,
    /// and those of the group's channels are closed (the module docs),
    /// except `member`'s own connections, which the caller tells directly.
    /// If even the group's channels cannot be listed, every channel
    /// subscription that takes `kind` is closed: which of them are on this
    /// group's channels is unknown, and an unaware miss is what this
    /// prevents. A direct conversation's subscription is spared: no group
    /// event is ever published on it ([`Topics::Channels`]).
    pub async fn publish_to_group_readers(
        &self,
        groups: &Groups,
        privacy: &dyn MembershipPrivacy,
        group_id: &str,
        member: &Actor,
        kind: &str,
        data: &serde_json::Value,
    ) {
        let mark = self.registry().mark();
        let scope = Scope::Members { member, privacy };
        let mut known = None;
        let failed = match self
            .group_readers(groups, group_id, scope, &mut known)
            .await
        {
            Ok(Some(channels)) => {
                for (channel, readers) in channels {
                    let text: Arc<str> =
                        protocol::event(kind, None, data.clone(), self.now()).into();
                    self.registry().publish_to(
                        &channel,
                        kind,
                        &text,
                        |id| readers.contains(&id),
                        None,
                    );
                }
                return;
            }
            Ok(None) => {
                warn_unsettled(group_id);
                None
            }
            Err(e) => Some(e),
        };
        if known.is_none() {
            known = groups.store.channel_ids(group_id).await.ok();
        }
        if let Some(e) = failed {
            tracing::warn!(
                error = %e,
                group_id,
                channels_known = known.is_some(),
                "access check for live delivery failed; closing its subscribers"
            );
        }
        let topics = match &known {
            Some(ids) => Topics::These(ids),
            None => Topics::Channels,
        };
        self.missed(topics, kind, mark, |_, actor| actor == Some(member));
    }

    /// Close the connections an undeliverable `kind` event at `mark` would
    /// have reached on `topics`, except those `spare` keeps.
    fn missed(
        &self,
        topics: Topics<'_>,
        kind: &str,
        mark: SubMark,
        spare: impl Fn(ConnId, Option<&Actor>) -> bool,
    ) {
        let why = "a live event could not be checked for access; reconnect and re-read";
        let close = Close::abandon(close::TRY_AGAIN, why);
        self.registry()
            .close_missed(topics, kind, mark, spare, close);
    }

    /// Which subscribers of channel `channel_id` of `group_id` can read it
    /// now, or `None` when the group kept changing through every attempt,
    /// so who can read it is unknown. A caller with no other way to bring a
    /// subscriber up to date (the call fan-out) must not take that as
    /// "nobody".
    pub async fn channel_readers(
        &self,
        groups: &Groups,
        group_id: &str,
        channel_id: &str,
    ) -> Result<Option<HashSet<ConnId>>, DbError> {
        let store = &groups.store;
        for attempt in 1..=CHECK_ATTEMPTS {
            let subscribers = self.registry().subscribers(channel_id);
            if subscribers.is_empty() {
                return Ok(Some(HashSet::new()));
            }
            let (Some(group), Some(channel)) = (
                store.group(group_id).await?,
                store.channel(group_id, channel_id).await?,
            ) else {
                return Ok(Some(HashSet::new()));
            };
            let views = [(&channel, subscribers.as_slice())];
            let audience = Audience::read(groups, group, Scope::Channel, &views).await?;
            let now = store.channel(group_id, channel_id).await?;
            if unchanged(groups, &audience.group, &views, now.as_slice()).await? {
                return Ok(Some(audience.readers(&channel, &subscribers)));
            }
            back_off(attempt).await;
        }
        Ok(None)
    }

    /// Each active channel of `group_id` that has subscribers, and which of
    /// them receive an event of `scope` (about one of its members) now, or
    /// `None` when the group kept changing through every attempt. `known`
    /// is set to the group's channels once they are read, for a caller
    /// that must close their subscribers when this does not decide.
    async fn group_readers(
        &self,
        groups: &Groups,
        group_id: &str,
        scope: Scope<'_>,
        known: &mut Option<Vec<String>>,
    ) -> Result<Option<Vec<(String, HashSet<ConnId>)>>, DbError> {
        let store = &groups.store;
        for attempt in 1..=CHECK_ATTEMPTS {
            let channels = store.channels(group_id, MAX_CHANNELS_PER_GROUP).await?;
            *known = Some(channels.iter().map(|c| c.id.clone()).collect());
            let subscribed: Vec<(StoredChannel, Vec<(ConnId, Actor)>)> = channels
                .into_iter()
                .map(|c| {
                    let subscribers = self.registry().subscribers(&c.id);
                    (c, subscribers)
                })
                .filter(|(_, subscribers)| !subscribers.is_empty())
                .collect();
            if subscribed.is_empty() {
                return Ok(Some(Vec::new()));
            }
            let views: Vec<Subscribed<'_>> =
                subscribed.iter().map(|(c, s)| (c, s.as_slice())).collect();
            let Some(group) = store.group(group_id).await? else {
                // Gone: nobody reads its channels.
                return Ok(Some(Vec::new()));
            };
            let audience = Audience::read(groups, group, scope, &views).await?;
            let now = store.channels(group_id, MAX_CHANNELS_PER_GROUP).await?;
            if unchanged(groups, &audience.group, &views, &now).await? {
                return Ok(Some(
                    views
                        .into_iter()
                        .map(|(c, s)| (c.id.clone(), audience.readers(c, s)))
                        .collect(),
                ));
            }
            back_off(attempt).await;
        }
        Ok(None)
    }
}

/// A channel and its live subscribers.
type Subscribed<'a> = (&'a StoredChannel, &'a [(ConnId, Actor)]);

/// How many times a delivery runs its access check in all while the group
/// keeps changing under it (the module docs, "The order of the reads").
const CHECK_ATTEMPTS: u32 = 5;
/// The pause after the first check that found the group changed; each later
/// one is twice as long (5, 10, 20 and 40 ms), and the last check has none.
/// A delivery can hold its channel's write lock (decision 0017), so this is
/// all a moving group ever adds to it: 75 ms, felt only by that channel's
/// writers and the connection whose command it was. Nothing is held that
/// another channel or connection waits for.
const CHECK_BACKOFF: Duration = Duration::from_millis(5);

/// Pause after check `attempt` (from 1) found the group changed.
async fn back_off(attempt: u32) {
    if attempt < CHECK_ATTEMPTS {
        tokio::time::sleep(CHECK_BACKOFF * (1 << (attempt - 1))).await;
    }
}

/// Whether the group and the channels of `views`, read before the roles,
/// are as they were now that the roles are read: `channels` is the latter's
/// second read, and the group is read again here. Compares revisions, which
/// every edit and ownership transfer moves, so one there and back is seen.
async fn unchanged(
    groups: &Groups,
    group: &StoredGroup,
    views: &[Subscribed<'_>],
    channels: &[StoredChannel],
) -> Result<bool, DbError> {
    let held = views.iter().all(|(was, _)| {
        channels
            .iter()
            .any(|now| now.id == was.id && now.revision == was.revision)
    });
    if !held {
        return Ok(false);
    }
    let now = groups.store.group(&group.id).await?;
    Ok(now.is_some_and(|g| g.revision == group.revision))
}

fn warn_unsettled(group_id: &str) {
    tracing::warn!(
        group_id,
        "the group kept changing during the access check for live delivery; \
         closing its subscribers"
    );
}

/// What an event tells about, which decides who may receive it.
#[derive(Clone, Copy)]
enum Scope<'a> {
    /// The channel's own content: anyone who reads the channel.
    Channel,
    /// One member of the group: anyone who reads the channel and whom the
    /// member list shows `member` to, judged with `privacy` for a
    /// non-member.
    Members {
        member: &'a Actor,
        privacy: &'a dyn MembershipPrivacy,
    },
}

/// What the publish-time check reads once per event: the group as it is
/// now, the roles of the subscribers it must look up and, for an event
/// about a member, which non-members may see that member. The one place
/// that decides who of a channel's subscribers receives it.
struct Audience<'a> {
    group: StoredGroup,
    policy: GroupPolicy,
    scope: Scope<'a>,
    roles: HashMap<Actor, String>,
    /// The non-member subscribers the member list shows the member to.
    shown: HashSet<Actor>,
}

impl<'a> Audience<'a> {
    /// Read the roles in `group` of the subscribers of `subscribed`, in one
    /// lookup. Skipped for a channel whose events of this `scope` go to
    /// anyone, and for the owner, whose standing the group itself gives.
    /// For an event about a member, then judge which of the non-members
    /// among them may see that member.
    async fn read(
        groups: &Groups,
        group: StoredGroup,
        scope: Scope<'a>,
        subscribed: &[Subscribed<'_>],
    ) -> Result<Self, DbError> {
        let mut audience = Self {
            policy: group.policy(),
            group,
            scope,
            roles: HashMap::new(),
            shown: HashSet::new(),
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
        if let Scope::Members { member, privacy } = audience.scope
            && Groups::member_listing(&Standing::Outsider, &audience.group) == Listing::Shown
            && *member != audience.group.owner
        {
            let outsiders: Vec<Actor> = actors
                .into_iter()
                .filter(|a| !audience.roles.contains_key(a))
                .collect();
            if !outsiders.is_empty() {
                let verdicts = privacy.shown_to(member, &outsiders).await?;
                audience.shown = outsiders
                    .into_iter()
                    .zip(verdicts)
                    .filter_map(|(a, shown)| shown.then_some(a))
                    .collect();
            }
        }
        Ok(audience)
    }

    /// Whether `actor`, of `standing`, receives the event on a channel with
    /// this policy.
    fn admits(&self, actor: &Actor, standing: &Standing, channel: &ChannelPolicy) -> bool {
        let told = match self.scope {
            Scope::Channel => true,
            Scope::Members { member, .. } => match Groups::member_listing(standing, &self.group) {
                Listing::Everyone => true,
                // The owner is always shown (`roster_view.rs`).
                Listing::Shown => *member == self.group.owner || self.shown.contains(actor),
                Listing::Refused => false,
            },
        };
        told && access::can_read_channel(standing, &self.policy, channel)
    }

    /// Whether anyone at all, an outsider included, receives the event on
    /// a channel with this policy, without being looked up: only the
    /// channel's own content can be, as whether a non-member is told of a
    /// member depends on who they are.
    fn open_to_all(&self, channel: &ChannelPolicy) -> bool {
        matches!(self.scope, Scope::Channel)
            && access::can_read_channel(&Standing::Outsider, &self.policy, channel)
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
                self.admits(actor, &standing, &policy)
            })
            .map(|(id, _)| *id)
            .collect()
    }
}

impl Fanout for HubFanout {
    fn deliver<'a>(
        &'a self,
        scope: &'a LogScope,
        live: Live,
        origin: Option<&'a Origin>,
    ) -> FanoutFuture<'a> {
        Box::pin(self.deliver_now(scope, live, origin))
    }

    fn answer(&self, scope: &LogScope, live: Live, origin: &Origin) {
        let Some(hub) = self.hub.get().and_then(Weak::upgrade) else {
            return;
        };
        let kind = live.kind();
        let own: Arc<str> =
            protocol::event(kind, Some(&origin.correlation_id), live.data(), hub.now()).into();
        // No subscriber is admitted: only the origin's copy goes out, on
        // the same path (and through the same holds) as its other events
        // of the log, whose topic is its log key (a channel id or a dmId).
        hub.registry().publish_to(
            scope.log_key(),
            kind,
            &own,
            |_| false,
            Some((origin.conn, &own)),
        );
    }
}
