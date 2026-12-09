//! What every group change runs under (docs/decisions/0014, "Outcomes"):
//! a **permit**, a **task** of its own and, around each statement that can
//! change what a reader sees, an announcing **guard**.
//!
//! - The permit is taken before the change's first read and held to its
//!   end. At most [`super::MAX_EDITS_AT_ONCE`] run at a time, apart from the joins'
//!   own [`super::MAX_JOINS_AT_ONCE`]; one more is [`GroupError::Busy`],
//!   having read and written nothing.
//! - The task runs everything from the first read to the last event
//!   (`member.updated` included, through [`MemberEvents`]). A request
//!   dropped meanwhile (its client went away) does not stop it, and a
//!   shutdown waits for it ([`Groups::flush`]). A task that panics leaves
//!   its effect unknown: [`GroupError::Unknown`], `503`, never `500`.
//! - A [`Guard`] is made just before a statement that can have a visible
//!   effect is sent, and announces what it names when dropped, unless it
//!   was disarmed: so on success, on an unknown outcome, on an early
//!   return and on a panic alike. It is disarmed only when the statement is
//!   known to have missed. Nothing is awaited between the statement's
//!   answer and the guard's end.

use std::future::Future;
use std::sync::{Arc, PoisonError};

use futures_util::future::BoxFuture;
use re_ofscp_types::Actor;
use re_ofscp_types::wire::Member;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::member_ops::Updated;
use super::ops::GroupError;
use super::shares::{Share, Shares};
use super::{AccessChange, Groups};
use crate::db::{DbError, had_no_effect};

/// Sends `member.updated` (§5.7) for a role or nickname change, from the
/// change's own task (registered with [`Groups::on_member_events`]).
pub trait MemberEvents: Send + Sync {
    /// `member` of `group_id`, as it now stands, changed.
    fn member_updated<'a>(
        &'a self,
        groups: &'a Groups,
        group_id: &'a str,
        member: &'a Member,
    ) -> BoxFuture<'a, ()>;
}

/// Leave to run one group change, held until its task ends.
#[derive(Debug)]
pub(super) struct Permit {
    /// The caller's share, given back when the permit drops (`shares.rs`).
    _share: Option<Share>,
    /// Returned to the pool when the permit drops.
    _held: OwnedSemaphorePermit,
}

impl Permit {
    /// A permit of `pool`, within `caller`'s share of it when there is a
    /// caller (the provider's own changes have none): the share is taken
    /// first, so a caller over it takes nothing from the pool.
    pub(super) fn take(
        pool: &Arc<Semaphore>,
        caller: Option<(&Shares, &Actor)>,
    ) -> Result<Self, GroupError> {
        let share = caller.map(|(s, actor)| s.take(actor)).transpose()?;
        let held = pool
            .clone()
            .try_acquire_owned()
            .map_err(|_| GroupError::Busy)?;
        Ok(Self {
            _share: share,
            _held: held,
        })
    }
}

/// What a [`Guard`] announces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum News {
    /// The member's membership began, ended or changed: to live readers
    /// and to the membership listeners (`Groups::member_changed`).
    Member(Actor),
    /// The group's tier, permissions or roles changed, or it was hidden:
    /// to live readers.
    Group,
    /// The group's place in this actor's group list changed: to the
    /// membership listeners only.
    Listed(Actor),
    /// The channel's tier or permissions changed, or it was deleted: to
    /// live readers.
    Channel(String),
}

/// Announces its news when dropped, unless disarmed (the module docs).
#[must_use = "a guard announces when it is dropped"]
pub(super) struct Guard {
    groups: Groups,
    group_id: String,
    news: Vec<News>,
    armed: bool,
}

impl Guard {
    /// The statement it guards is known to have missed: nothing to tell.
    pub(super) fn disarm(mut self) {
        self.armed = false;
    }

    /// End it once the statement it guards, which writes **one** object,
    /// answered `written`: disarmed if that is known to have changed
    /// nothing (`missed` says so of an answer, or the error had no effect,
    /// [`had_no_effect`]), and announcing otherwise.
    pub(super) fn settle<T>(self, written: &Result<T, DbError>, missed: impl FnOnce(&T) -> bool) {
        if known_miss(written, missed) {
            self.disarm();
        }
    }
}

/// Whether a statement that writes **one** object, answered `written`, is
/// known to have changed nothing: `missed` says so of its answer, or it
/// failed with an error that had no effect ([`had_no_effect`]).
pub(super) fn known_miss<T>(written: &Result<T, DbError>, missed: impl FnOnce(&T) -> bool) -> bool {
    match written {
        Ok(answer) => missed(answer),
        Err(e) => had_no_effect(e),
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let gid = &self.group_id;
        for news in &self.news {
            match news {
                News::Member(actor) => self.groups.member_changed(gid, actor),
                News::Group => self.groups.changed(AccessChange::Group {
                    group_id: gid.clone(),
                }),
                News::Listed(actor) => self.groups.tell_listeners(gid, actor),
                News::Channel(channel_id) => self.groups.channel_changed(gid, channel_id),
            }
        }
    }
}

impl Groups {
    /// Send `member.updated` through `events` from now on.
    pub fn on_member_events(&self, events: Arc<dyn MemberEvents>) {
        self.member_events
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(events);
    }

    /// Leave to run one more group change for `caller` (`None`: the
    /// provider's own), or [`GroupError::OverShare`] when the caller has
    /// its share running, or [`GroupError::Busy`] when every permit is.
    pub(super) fn begin_edit(&self, caller: Option<&Actor>) -> Result<Permit, GroupError> {
        Permit::take(&self.edits, caller.map(|a| (&*self.edit_shares, a)))
    }

    /// How many more group changes (joins aside) may run now, of
    /// [`super::MAX_EDITS_AT_ONCE`].
    pub fn edits_free(&self) -> usize {
        self.edits.available_permits()
    }

    /// Run `work` in a task of its own, spawned before this returns and
    /// holding `permit` until it ends. The returned future answers what
    /// `work` answers; dropping it does not stop `work`. A task that
    /// panicked (or that a shutting-down runtime cancelled) is
    /// [`GroupError::Unknown`].
    pub(super) fn detached<T, F>(
        &self,
        permit: Permit,
        work: F,
    ) -> impl Future<Output = Result<T, GroupError>> + Send + 'static
    where
        T: Send + 'static,
        F: Future<Output = Result<T, GroupError>> + Send + 'static,
    {
        let task = self.tasks.spawn(async move {
            // Held until the task ends, whoever still waits for it.
            let _permit = permit;
            work.await
        });
        async move {
            match task.await {
                Ok(answer) => answer,
                Err(e) => Err(GroupError::Unknown(DbError::Query(format!(
                    "the task running a group change failed: {e}"
                )))),
            }
        }
    }

    /// Take a token of `actor`'s group-change rate (`edit_rate.rs`), as of
    /// now: for every change `actor` starts, through [`Self::edit`] or, for
    /// an invite created or revoked, directly.
    pub(super) fn take_edit_token(&self, actor: &Actor) -> Result<(), GroupError> {
        let now = self.clock.now().unix_timestamp();
        self.edit_rate.take(actor, now)
    }

    /// Take a permit for `caller` (`None`: the provider's own change), then
    /// a token of its rate (`edit_rate.rs`), and run `work` (given this
    /// service) detached: the one way a group change other than a join
    /// starts. A change refused its token gives the permit back unused.
    pub(super) fn edit<T, F, Fut>(
        &self,
        caller: Option<&Actor>,
        work: F,
    ) -> impl Future<Output = Result<T, GroupError>> + Send + 'static
    where
        T: Send + 'static,
        F: FnOnce(Groups) -> Fut,
        Fut: Future<Output = Result<T, GroupError>> + Send + 'static,
    {
        let task = self
            .begin_edit(caller)
            .and_then(|permit| {
                if let Some(actor) = caller {
                    self.take_edit_token(actor)?;
                }
                Ok(permit)
            })
            .map(|permit| self.detached(permit, work(self.clone())));
        async move { task?.await }
    }

    /// A guard for the next statement, which may change `news` of group
    /// `group_id`.
    pub(super) fn guard(&self, group_id: &str, news: Vec<News>) -> Guard {
        Guard {
            groups: self.clone(),
            group_id: group_id.to_owned(),
            news,
            armed: true,
        }
    }

    /// `member.updated` for a role or nickname change of `group_id` that
    /// answered `outcome`: for each member it changed, as it answered them;
    /// if its outcome is unknown, for each of `concerned` as read now, once,
    /// never as it was meant (a failed read sends nothing). Run in the
    /// change's own task, after its guards.
    pub(super) async fn send_member_events(
        &self,
        group_id: &str,
        outcome: &Result<Vec<Updated>, GroupError>,
        concerned: &[Actor],
    ) {
        match outcome {
            Ok(updated) => {
                let changed = updated.iter().filter(|u| u.changed).map(|u| &u.member);
                self.dispatch_member_events(group_id, changed).await;
            }
            Err(GroupError::Unknown(_)) => self.send_as_read(group_id, concerned).await,
            Err(_) => {}
        }
    }

    /// `member.updated` for `actor` in `group_id` as read now, after a
    /// guest merge made them the group's owner (§4.8.1, §5.7: for that
    /// member only; the guest's membership ends rather than changes). A
    /// failed read is logged and sends nothing.
    pub(super) async fn announce_owner(&self, group_id: &str, actor: &Actor) {
        self.send_as_read(group_id, std::slice::from_ref(actor))
            .await;
    }

    /// `member.updated` for each of `concerned` that is a member of
    /// `group_id`, as read now (a failed read is logged and sends nothing).
    async fn send_as_read(&self, group_id: &str, concerned: &[Actor]) {
        if self.member_listeners().is_empty() {
            return;
        }
        let mut read = Vec::new();
        for actor in concerned {
            match self.roster_entry(group_id, actor).await {
                Ok(Some(m)) => read.push(m),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(group = %group_id, member = %actor, error = %e,
                        "reading a member to announce it failed");
                }
            }
        }
        self.dispatch_member_events(group_id, read.iter()).await;
    }

    /// The registered [`MemberEvents`] listeners.
    fn member_listeners(&self) -> Vec<Arc<dyn MemberEvents>> {
        self.member_events
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Send `member.updated` for each of `members` to every listener.
    async fn dispatch_member_events<'m>(
        &self,
        group_id: &str,
        members: impl Iterator<Item = &'m Member>,
    ) {
        let events = self.member_listeners();
        if events.is_empty() {
            return;
        }
        for member in members {
            for e in &events {
                e.member_updated(self, group_id, member).await;
            }
        }
    }

    /// `actor`'s entry in the member list of `group_id` as it stands, if
    /// the group is active and they are a member (the owner included).
    async fn roster_entry(
        &self,
        group_id: &str,
        actor: &Actor,
    ) -> Result<Option<Member>, GroupError> {
        match self.store.group(group_id).await? {
            Some(group) => self.member_of(&group, actor).await,
            None => Ok(None),
        }
    }
}

#[cfg(test)]
#[path = "detached_tests.rs"]
mod tests;
