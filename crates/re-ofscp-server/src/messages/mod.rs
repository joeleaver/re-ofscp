//! Channel messages (spec §5.3, §7.1, §7.2): the message log, its REST
//! endpoints, reactions, and what live delivery and resume read from it.
//! The design is docs/decisions/0017-messages.md.
//!
//! * `store.rs`, `store_reactions.rs`, `log.rs`, `tally.rs`: rows in
//!   rhypedb.
//! * `ordinals.rs`: message ordinals and exact counts for unread counts
//!   (§7.7; docs/decisions/0022);
//!   `numbering.rs`: numbering channels from before them.
//! * `validate.rs`, `sanitize.rs`: checking bodies before storing them.
//! * `scope.rs`: which log a message belongs to, a channel's or a direct
//!   conversation's (docs/decisions/0036).
//! * `scoped.rs`, `scoped_write.rs`, `scoped_reactions.rs`,
//!   `scoped_read.rs`: the log of one scope, with no access checks:
//!   writes, reactions, reads and replay, shared by every scope.
//! * `ops.rs`, `reactions.rs`: the channel operations, with §7.1's order of
//!   checks, calling the scoped log.
//! * `pager.rs`: paging over timeline, reply and reaction positions.
//! * `routes.rs`: the REST endpoints.
//! * `fanout.rs`: the seam live delivery plugs into.
//! * `notify.rs`: the seam the notification feed (§10.1) plugs into.
//! * `timeline.rs`: replaying a channel's timeline after a resume cursor.
//! * `typing.rs`: typing indicators.

use std::sync::Arc;
use std::time::Duration;

use ofscp_core::Authority;
use ofscp_core::wire::MessageType;

use crate::db::{Db, DbError};
use crate::groups::Groups;
use crate::signing::Clock;

mod error;
pub mod fanout;
pub(crate) mod locks;
pub mod log;
pub mod model;
pub mod notify;
pub mod numbering;
mod ops;
pub mod ordinals;
pub mod pager;
mod reactions;
mod rekey;
mod relog;
mod relog_walk;
pub mod routes;
pub mod sanitize;
pub mod scope;
mod scoped;
mod scoped_reactions;
mod scoped_read;
mod scoped_replies;
mod scoped_write;
pub mod store;
mod store_reactions;
pub mod tally;
mod timeline;
mod typing;
pub mod uploads;
pub mod validate;

pub use error::{DbOutcome, MessageError, Refusal, db_outcome};
pub use fanout::{Fanout, Live, Origin};
use locks::ChannelLocks;
pub use notify::{Notify, NotifyFuture};
pub use reactions::{Added, check_new_key, check_put};
pub use relog::{RelogStop, Relogged};
pub use scope::{DM_GROUP, DM_PREFIX, Scope};
pub use scoped::{Draft, Parent, ScopedLog};
pub use scoped_read::{ReplayKind, Replayed};
pub use scoped_write::{AfterWrite, Created, Deleted, WriteGate};
use store::MessageStore;
pub use timeline::{MAX_REPLAY, MessageTimeline};
use uploads::Uploads;

/// How long the author of a chat message may edit it (§7.1: providers
/// choose). Articles have no limit.
pub const MESSAGE_EDIT_WINDOW: Duration = Duration::from_secs(60 * 60);
/// How long the author of a memo may edit it.
pub const MEMO_EDIT_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);
/// How often the sweeper purges deleted channels' messages.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// How long after a deleted channel's first purge its second one runs,
/// catching a write that took its position before the close. Far longer
/// than any request takes.
pub const PURGE_GRACE: Duration = Duration::from_secs(15 * 60);
/// Closed channel logs the sweeper handles per batch.
const SWEEP_BATCH: usize = 100;

/// The edit window of a new message of `kind`: `None` is unlimited.
pub fn edit_window(kind: &MessageType) -> Option<Duration> {
    match kind {
        MessageType::Article => None,
        MessageType::Memo => Some(MEMO_EDIT_WINDOW),
        _ => Some(MESSAGE_EDIT_WINDOW),
    }
}

/// Channel messages.
pub struct Messages {
    store: MessageStore,
    groups: Arc<Groups>,
    uploads: Arc<dyn Uploads>,
    fanout: Arc<dyn Fanout>,
    notify: Arc<dyn Notify>,
    clock: Arc<dyn Clock>,
    home: Authority,
    locks: ChannelLocks,
    /// Every numbering of a channel from before ordinals takes turns under
    /// these; the background one takes no write lock (`numbering.rs`).
    numbering: ChannelLocks,
    /// Channels handed to the background numbering task.
    numbering_queue: numbering::Queue,
}

impl std::fmt::Debug for Messages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Messages")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

impl Messages {
    /// The messages of `groups`' channels, stored in `db`, attachments
    /// checked against `uploads`, live events handed to `fanout`, new
    /// messages told to `notify`.
    pub fn new(
        db: Arc<Db>,
        groups: Arc<Groups>,
        uploads: Arc<dyn Uploads>,
        fanout: Arc<dyn Fanout>,
        notify: Arc<dyn Notify>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store: MessageStore::new(db),
            home: groups.home().clone(),
            groups,
            uploads,
            fanout,
            notify,
            clock,
            locks: ChannelLocks::default(),
            numbering: ChannelLocks::default(),
            numbering_queue: numbering::Queue::default(),
        }
    }

    /// The storage.
    pub fn store(&self) -> &MessageStore {
        &self.store
    }

    /// The uploads attachments are checked against (§5.8).
    pub fn uploads(&self) -> &dyn Uploads {
        self.uploads.as_ref()
    }

    /// Now, in unix seconds.
    fn now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// One sweeper pass at `now` (unix seconds): purge the rows of deleted
    /// channels (their logs closed), authors' tallies, readers' markers and
    /// notification entries and settings included, telling the media
    /// sweeper to recheck the uploads they held, and a [`PURGE_GRACE`]
    /// later purge them again and drop the log. Returns how many logs it
    /// handled.
    pub async fn sweep(&self, now: i64) -> Result<usize, DbError> {
        let db = self.store.db();
        let cutoff = now.saturating_sub(PURGE_GRACE.as_secs() as i64);
        let mut handled = 0;
        loop {
            let batch = log::closed(db, cutoff, SWEEP_BATCH).await?;
            let full = batch.len() == SWEEP_BATCH;
            for closed in batch {
                self.store.purge_channel(&closed.channel_id).await?;
                // The uploads its messages and reactions held are rechecked
                // (§5.8 *Revocation*: reaping ends their references); the
                // second purge tells the sweeper again.
                self.uploads.release_scope(&closed.channel_id, now).await?;
                // Readers' markers there go too (decision 0022); a marker
                // write racing the first purge is caught by the second.
                crate::read_markers::store::MarkerStore::purge_scope(db, &closed.channel_id)
                    .await?;
                // So do its notifications and channel settings (decision
                // 0023), caught the same way.
                crate::notifications::purge_channel(db, &closed.channel_id).await?;
                match closed.purged_at {
                    None => log::mark_purged(db, &closed.channel_id, now).await?,
                    Some(_) => log::delete_closed(db, &closed.channel_id).await?,
                }
                handled += 1;
            }
            if !full {
                return Ok(handled);
            }
        }
    }

    /// Run [`Messages::sweep`] now and every [`SWEEP_INTERVAL`] until the
    /// task is dropped.
    pub async fn sweep_forever(self: Arc<Self>) {
        let mut tick = tokio::time::interval(SWEEP_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match self.sweep(self.now()).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(logs = n, "purged deleted channels' messages"),
                Err(e) => tracing::warn!(error = %e, "purging deleted channels' messages failed"),
            }
        }
    }
}
