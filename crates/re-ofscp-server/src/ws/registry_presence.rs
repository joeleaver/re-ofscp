//! The presence side of the [`Registry`] (spec §7.5): connection-scoped
//! presence subscriptions, indexed by subject, and delivering
//! `presence.update` to them.
//!
//! Each subscription remembers the presence it last sent, so a fan-out
//! that finds a viewer's view unchanged sends that viewer nothing
//! (docs/decisions/0037). What each viewer sees is computed outside the
//! lock (it may read the database); delivery, and the comparison with what
//! was last sent, happen under it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use re_ofscp_types::Actor;

use super::{ConnId, OverCap, Registry, unindex};

/// A presence as one viewer sees it, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownPresence {
    /// The `Presence` object, serialized: what is compared with the
    /// presence last sent.
    pub presence: Arc<str>,
    /// The whole `presence.update` event.
    pub event: Arc<str>,
}

impl Registry {
    /// Subscribe connection `id` to the presence of `subjects` (distinct),
    /// and deliver `ack` under the lock, so no `presence.update` for them
    /// reaches the client before it. `None` when the connection is gone.
    ///
    /// All or none against [`super::Limits::max_presence_subscriptions`]:
    /// if the connection's presence subscriptions plus the new ones would
    /// pass it, nothing changes and [`OverCap`] is returned. A subject
    /// already subscribed keeps its subscription and counts once.
    pub fn subscribe_presence(
        &self,
        id: ConnId,
        subjects: &[Actor],
        ack: impl FnOnce() -> Arc<str>,
    ) -> Option<Result<(), OverCap>> {
        let mut s = self.lock();
        let s = &mut *s;
        let conn = s.conns.get_mut(&id)?;
        let new = subjects
            .iter()
            .filter(|subject| !conn.presence.contains_key(*subject))
            .count();
        if conn.presence.len() + new > self.limits.max_presence_subscriptions {
            return Some(Err(OverCap));
        }
        for subject in subjects {
            if !conn.presence.contains_key(subject) {
                conn.presence.insert(subject.clone(), None);
                s.by_subject.entry(subject.clone()).or_default().insert(id);
            }
        }
        conn.shared.deliver(ack());
        Some(Ok(()))
    }

    /// Drop connection `id`'s presence subscriptions to `subjects` (those
    /// it has).
    pub fn unsubscribe_presence(&self, id: ConnId, subjects: &[Actor]) {
        let mut s = self.lock();
        let s = &mut *s;
        let Some(conn) = s.conns.get_mut(&id) else {
            return;
        };
        for subject in subjects {
            if conn.presence.remove(subject).is_some() {
                unindex(&mut s.by_subject, subject, id);
            }
        }
    }

    /// End the presence subscriptions of connections `ids` to `subject`
    /// (those they still have): the subject is no longer one. Only the
    /// connections a computation covered are named, so a subscription made
    /// meanwhile keeps its own snapshot, which finds the same and ends it.
    pub fn end_presence(&self, subject: &Actor, ids: &[ConnId]) {
        let mut s = self.lock();
        let s = &mut *s;
        for id in ids {
            if let Some(conn) = s.conns.get_mut(id)
                && conn.presence.remove(subject).is_some()
            {
                unindex(&mut s.by_subject, subject, *id);
            }
        }
    }

    /// The viewers subscribed to `subject`'s presence: each connection and
    /// its actor.
    pub fn presence_subscribers(&self, subject: &Actor) -> Vec<(ConnId, Actor)> {
        let s = self.lock();
        let Some(ids) = s.by_subject.get(subject) else {
            return Vec::new();
        };
        ids.iter()
            .filter_map(|id| Some((*id, s.conns.get(id)?.actor.clone()?)))
            .collect()
    }

    /// The subjects whose presence any connection of `viewer` subscribes
    /// to.
    pub fn presence_subjects_of(&self, viewer: &Actor) -> Vec<Actor> {
        let s = self.lock();
        let mut subjects = HashSet::new();
        for id in s.by_actor.get(viewer).into_iter().flatten() {
            if let Some(conn) = s.conns.get(id) {
                subjects.extend(conn.presence.keys().cloned());
            }
        }
        subjects.into_iter().collect()
    }

    /// Every subject with at least one presence subscriber.
    pub fn presence_subjects(&self) -> Vec<Actor> {
        self.lock().by_subject.keys().cloned().collect()
    }

    /// Deliver `subject`'s presence, as `shown` has it per viewer, to its
    /// subscribers: to connection `only` if given (a snapshot, sent even if
    /// unchanged), otherwise to every subscriber whose viewer `shown`
    /// covers and whose presence differs from what it was last sent.
    /// Either way, a connection no longer subscribed gets nothing.
    pub fn deliver_presence(
        &self,
        subject: &Actor,
        shown: &HashMap<Actor, ShownPresence>,
        only: Option<ConnId>,
    ) {
        let mut s = self.lock();
        let s = &mut *s;
        let Some(ids) = s.by_subject.get(subject) else {
            return;
        };
        for id in ids {
            if only.is_some_and(|o| o != *id) {
                continue;
            }
            let Some(conn) = s.conns.get_mut(id) else {
                continue;
            };
            let Some(shown) = conn.actor.as_ref().and_then(|viewer| shown.get(viewer)) else {
                continue;
            };
            let Some(last) = conn.presence.get_mut(subject) else {
                continue;
            };
            if only.is_none() && last.as_deref() == Some(&*shown.presence) {
                continue;
            }
            *last = Some(shown.presence.clone());
            conn.shared.deliver(shown.event.clone());
        }
    }
}
