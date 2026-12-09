//! The notification feed, mentions and notification settings (spec §10.1,
//! §10.2; docs/decisions/0023).
//!
//! - [`mentions`]: who a message mentions.
//! - [`create`]: making entries when a channel message is created (the
//!   [`crate::messages::Notify`] seam).
//! - [`background`]: the queue of what a create does not wait for.
//! - [`all_mode`]: the `message` entries that queue's turns make.
//! - [`missed_call`]: the `missedCall` entries of direct calls (§9.7),
//!   made by the call layer (`calls/notices`).
//! - [`push`]: offering new entries to Web Push (§10.3), and what it sends.
//! - [`store`]: the `Notification` rows and each user's feed positions.
//! - [`settings`]: the `NotificationSetting` rows.
//! - [`request`]: reading queries and bodies (`400`s).
//! - [`routes`]: `/api/me/notifications…` and
//!   `/api/me/notification-settings`.
//!
//! An entry about a channel the user cannot read now is no entry (security
//! requirements 5 and 7): never made, never listed, never counted and never
//! marked, so nothing tells the user more than the channel would. Nor is an
//! entry made about a message by an actor the user has blocked
//! (docs/decisions/0030), of any kind, so it is never pushed either. A
//! `missedCall` entry belongs to no channel: it is made only where the
//! caller's DM would be delivered to the callee as an accepted
//! conversation's (docs/decisions/0028, *Direct calls*), and it is always
//! listed.

mod all_mode;
pub mod background;
pub mod create;
pub mod mentions;
pub mod missed_call;
mod push;
pub mod request;
pub mod routes;
pub mod settings;
pub mod store;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use ofscp_core::wire::{
    Notification, NotificationCounts, NotificationKind, NotificationSetting, NotificationSubject,
    NotificationsResponse,
};
use ofscp_core::{Actor, Authority, DmId, LocalId};

use crate::accounts::store::AccountStore;
use crate::db::{Db, DbError};
use crate::groups::Groups;
use crate::messages::store::MessageStore;
use crate::privacy::Blocks;
use crate::push::Push;
use crate::timefmt;
use crate::ws::Hub;
use background::{Background, Batch, Run};
use request::{ListQuery, Scope};
use settings::{PutError, SettingStore};
use store::{FeedStore, Mark, StoredEntry, kind};

/// The `notification.created` event type (§10.1).
pub const NOTIFICATION_CREATED: &str = "notification.created";

/// Why a notification operation failed.
#[derive(Debug, thiserror::Error)]
pub enum NotificationError {
    /// The user holds as many settings as they may (`400`).
    #[error(transparent)]
    TooMany(PutError),
    /// The database failed (`500`).
    #[error(transparent)]
    Db(#[from] DbError),
}

impl From<PutError> for NotificationError {
    fn from(e: PutError) -> Self {
        match e {
            PutError::Db(e) => Self::Db(e),
            e @ PutError::TooMany => Self::TooMany(e),
        }
    }
}

/// The feed and its settings.
pub struct Notifications {
    feed: FeedStore,
    settings: SettingStore,
    groups: Arc<Groups>,
    accounts: AccountStore,
    /// Whom each user has blocked: no entry is made about their messages.
    blocks: Arc<dyn Blocks>,
    /// The messages `message` entries are made for, read again when their
    /// turn comes.
    messages: MessageStore,
    home: Authority,
    /// Where `notification.created` goes; attached once the hub is built
    /// (the hub owns the messages that own this, so it is held weakly).
    hub: OnceLock<Weak<Hub>>,
    /// Where new entries are pushed; unset while Web Push is off.
    push: OnceLock<Arc<Push>>,
    /// Messages whose `message` entries are still to be made, off the
    /// request path.
    background: Background,
    /// Whether this provider hosts direct calls, and so counts missed
    /// calls (§10.1 `counts.missedCall`).
    missed_calls: AtomicBool,
}

impl std::fmt::Debug for Notifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifications")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl Notifications {
    /// Feeds stored in `db`, for `accounts`' users, over `groups`'
    /// channels, leaving out messages by actors a user blocked (`blocks`).
    pub fn new(
        db: Arc<Db>,
        groups: Arc<Groups>,
        accounts: AccountStore,
        blocks: Arc<dyn Blocks>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|this: &Weak<Self>| {
            // The queue's turns reach the feed weakly: the feed owns them.
            let this = this.clone();
            let run: Run = Arc::new(move |batch: Batch| {
                let this = this.clone();
                Box::pin(async move {
                    if let Some(feed) = this.upgrade() {
                        feed.all_mode_entries(batch).await;
                    }
                })
            });
            Self {
                feed: FeedStore::new(db.clone()),
                settings: SettingStore::new(db.clone()),
                messages: MessageStore::new(db),
                home: groups.home().clone(),
                groups,
                accounts,
                blocks,
                hub: OnceLock::new(),
                push: OnceLock::new(),
                background: Background::new(run),
                missed_calls: AtomicBool::new(false),
            }
        })
    }

    /// Announce new entries through `hub` from now on. Attached once; a
    /// later call changes nothing.
    pub fn attach(&self, hub: &Arc<Hub>) {
        if self.hub.set(Arc::downgrade(hub)).is_err() {
            tracing::warn!("notifications are already attached to a hub; ignoring another");
        }
    }

    /// Push new entries through `push` from now on, which asks this what
    /// each push says. Attached once; a later call changes nothing.
    pub fn attach_push(self: &Arc<Self>, push: &Arc<Push>) {
        if self.push.set(push.clone()).is_err() {
            tracing::warn!("notifications are already attached to web push; ignoring another");
            return;
        }
        let this: Arc<dyn crate::push::Source> = self.clone();
        push.attach(Arc::downgrade(&this));
    }

    /// This provider hosts direct calls (§9.7), whose missed calls the
    /// feed holds: its answers' `counts` carry `missedCall` from now on
    /// (§10.1), and not only for users who have such entries
    /// ([`counts`]). Called by the call layer when it is built.
    pub fn hosts_direct_calls(&self) {
        self.missed_calls.store(true, Ordering::Relaxed);
    }

    /// Unseen entries per kind among `entries`.
    fn counts(&self, entries: &[StoredEntry]) -> NotificationCounts {
        counts(entries, self.missed_calls.load(Ordering::Relaxed))
    }

    /// Wait until every message a create queued so far has had its
    /// `message` entries made (or failed, which is logged): for tests,
    /// which then see the entries of what they posted, and for graceful
    /// shutdown.
    pub async fn flush(&self) {
        self.background.flush().await;
    }

    /// Move `from`'s feed into `to`'s, for a guest upgrade (§4.8.1;
    /// [`FeedStore::move_owner`]).
    pub async fn move_feed(&self, from: &Actor, to: &Actor) -> Result<(), DbError> {
        self.feed
            .move_owner(&from.to_string(), &to.to_string())
            .await
    }

    /// The queue of messages whose `message` entries are still to be made
    /// (docs/decisions/0023, *The background queue*).
    pub fn background(&self) -> &Background {
        &self.background
    }

    /// `actor`'s entries about channels they can read now, and their
    /// missed calls.
    async fn visible(&self, actor: &Actor) -> Result<Vec<StoredEntry>, DbError> {
        let entries = self.feed.entries(&actor.to_string()).await?;
        let channels: BTreeSet<&str> = entries
            .iter()
            .filter(|e| !e.is_call())
            .map(|e| e.channel_id.as_str())
            .collect();
        let ids: Vec<String> = channels.into_iter().map(str::to_owned).collect();
        let readable = if ids.is_empty() {
            None
        } else {
            Some(self.groups.readable_among(actor, &ids).await?)
        };
        Ok(entries
            .into_iter()
            .filter(|e| {
                e.is_call()
                    || readable
                        .as_ref()
                        .is_some_and(|r| r.channels.contains_key(&e.channel_id))
            })
            .collect())
    }

    /// `GET /api/me/notifications`.
    pub async fn list(
        &self,
        actor: &Actor,
        query: &ListQuery,
    ) -> Result<NotificationsResponse, NotificationError> {
        let mut entries = self.visible(actor).await?;
        let counts = self.counts(&entries);
        entries.retain(|e| {
            query.kind.is_none_or(|k| e.kind == k) && query.before.is_none_or(|b| e.n < b)
        });
        entries.sort_by_key(|e| std::cmp::Reverse(e.n));
        let next_cursor = if entries.len() > query.limit {
            entries.truncate(query.limit);
            entries.last().map(|e| request::encode_cursor(e.n))
        } else {
            None
        };
        let items = entries
            .iter()
            .map(|e| to_wire(actor, e))
            .collect::<Result<_, _>>()?;
        Ok(NotificationsResponse {
            items,
            counts,
            next_cursor,
        })
    }

    /// `POST /api/me/notifications/{seen,read}` at `now`: mark the entries
    /// `ids` names (all of them when empty), ignoring ids that are not the
    /// caller's visible entries. Returns how many changed, and the counts.
    pub async fn mark(
        &self,
        actor: &Actor,
        ids: &[String],
        mark: Mark,
        now: i64,
    ) -> Result<(u64, NotificationCounts), NotificationError> {
        let mut entries = self.visible(actor).await?;
        let wanted: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        let targets: Vec<String> = entries
            .iter()
            .filter(|e| wanted.is_empty() || wanted.contains(e.id.as_str()))
            .filter(|e| match mark {
                Mark::Seen => e.seen_at == 0,
                Mark::Read => e.read_at == 0,
            })
            .map(|e| e.id.clone())
            .collect();
        if targets.is_empty() {
            return Ok((0, self.counts(&entries)));
        }
        let changed = self
            .feed
            .mark(&actor.to_string(), &targets, mark, now)
            .await?;
        let affected = changed.len() as u64;
        let mut by_id: BTreeMap<String, StoredEntry> =
            changed.into_iter().map(|e| (e.id.clone(), e)).collect();
        for e in &mut entries {
            if let Some(now) = by_id.remove(&e.id) {
                *e = now;
            }
        }
        Ok((affected, self.counts(&entries)))
    }

    /// `GET /api/me/notification-settings`.
    pub async fn settings(&self, actor: &Actor) -> Result<Vec<NotificationSetting>, DbError> {
        let mut prefs: Vec<NotificationSetting> = self
            .settings
            .list(&actor.to_string())
            .await?
            .iter()
            .filter_map(settings::StoredSetting::to_wire)
            .collect();
        prefs.sort_by(|a, b| {
            (a.scope_type.as_str(), a.scope_id.as_str())
                .cmp(&(b.scope_type.as_str(), b.scope_id.as_str()))
        });
        Ok(prefs)
    }

    /// `PUT /api/me/notification-settings` at `now`.
    pub async fn put_setting(
        &self,
        actor: &Actor,
        scope: &Scope,
        mode: &str,
        now: i64,
    ) -> Result<(), NotificationError> {
        Ok(self
            .settings
            .put(
                &actor.to_string(),
                scope.scope_type,
                scope.scope_id.as_str(),
                mode,
                now,
            )
            .await?)
    }

    /// `DELETE /api/me/notification-settings`: whether a setting was there.
    pub async fn clear_setting(&self, actor: &Actor, scope: &Scope) -> Result<bool, DbError> {
        self.settings
            .clear(
                &actor.to_string(),
                scope.scope_type,
                scope.scope_id.as_str(),
            )
            .await
    }
}

/// Unseen entries per kind. `missedCall` (optional in §10.1) where direct
/// calls are hosted (`missed_calls`), and wherever `entries` hold one: a
/// provider that stopped hosting calls still lists the missed calls made
/// before, and §10.1's `counts` are the unseen entries of each type, so
/// it counts them too rather than leave them out of the badge.
fn counts(entries: &[StoredEntry], missed_calls: bool) -> NotificationCounts {
    let unseen = |k: &str| {
        entries
            .iter()
            .filter(|e| e.seen_at == 0 && e.kind == k)
            .count() as u64
    };
    let any_missed = || entries.iter().any(|e| e.kind == kind::MISSED_CALL);
    NotificationCounts {
        mention: unseen(kind::MENTION),
        reply: unseen(kind::REPLY),
        message: Some(unseen(kind::MESSAGE)),
        missed_call: (missed_calls || any_missed()).then(|| unseen(kind::MISSED_CALL)),
    }
}

/// The wire form of `owner`'s entry `e`.
fn to_wire(owner: &Actor, e: &StoredEntry) -> Result<Notification, DbError> {
    let bad = |what: &str| DbError::Decode(format!("notification {}: bad {what}", e.id));
    let id = |v: &str, what: &str| LocalId::new(v).map_err(|_| bad(what));
    let set = |unix: i64| (unix > 0).then(|| timefmt::timestamp(unix));
    let author = Actor::parse_canonical(&e.author).map_err(|_| bad("author"))?;
    let subject = if e.is_call() {
        NotificationSubject::Call {
            call_id: id(&e.call_id, "call id")?,
            dm_id: DmId::derive(owner, &author),
            video: Some(e.video),
        }
    } else {
        NotificationSubject::Message {
            source_message_id: id(&e.message_id, "message id")?,
            channel_id: id(&e.channel_id, "channel id")?,
            group_id: id(&e.group_id, "group id")?,
        }
    };
    Ok(Notification {
        id: id(&e.id, "id")?,
        kind: NotificationKind::from(e.kind.as_str()),
        subject,
        author,
        created_at: timefmt::timestamp(e.created_at),
        seen_at: set(e.seen_at),
        read_at: set(e.read_at),
    })
}

/// Remove every entry and channel setting about the deleted channel
/// `channel_id` (the messages sweeper calls this). Idempotent.
pub async fn purge_channel(db: &Db, channel_id: &str) -> Result<(), DbError> {
    store::purge_channel(db, channel_id).await?;
    settings::purge_channel(db, channel_id).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: &str, seen_at: i64) -> StoredEntry {
        StoredEntry {
            id: "ntf_1".to_owned(),
            n: 1,
            kind: kind.to_owned(),
            message_id: String::new(),
            channel_id: String::new(),
            group_id: String::new(),
            call_id: "call_1".to_owned(),
            video: false,
            author: "bob@a.example".to_owned(),
            created_at: 0,
            seen_at,
            read_at: 0,
        }
    }

    #[test]
    fn missed_calls_are_counted_where_hosted_or_held() {
        let mention = [entry(kind::MENTION, 0)];
        assert_eq!(counts(&mention, false).missed_call, None);
        assert_eq!(counts(&mention, true).missed_call, Some(0));
        // No longer hosted, the entries made before are still counted.
        let held = [entry(kind::MISSED_CALL, 0), entry(kind::MISSED_CALL, 5)];
        assert_eq!(counts(&held, false).missed_call, Some(1));
        assert_eq!(counts(&held[1..], false).missed_call, Some(0));
    }
}
