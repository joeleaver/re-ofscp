//! The registry of live connections: connection caps, the subscription
//! index, fan-out, and force-closing.
//!
//! Every connection has a bounded outbound queue. Fan-out never waits: an
//! event that does not fit closes the connection with `1013` (the client
//! did not keep up; it resumes with its cursors, §7.1). Events are queued
//! under the registry lock, so every connection sees one channel's events
//! in the order they were published (§7.1 "Ordering").
//!
//! A subscription is *held* while an access check for it is under way (at
//! subscribe time, and on every re-check, §7.1 "Losing access"): events
//! published meanwhile are kept, not delivered, and are flushed in order
//! once every check passed, or dropped with the subscription if one
//! failed. So no event reaches a connection whose access is in doubt, and
//! none is lost to one whose access holds.
//!
//! Each subscription has a *generation*, fresh whenever it is created. A
//! check acts only on the generation it checked, so a slow re-check of a
//! subscription the client has since dropped and made again cannot
//! release or end the new one.
//!
//! Generations also order subscriptions against events that have no
//! cursor: [`Registry::mark`] takes the next generation as a [`SubMark`],
//! and a subscription made at or after a mark is newer than whatever the
//! mark was taken for. A publisher that delivers late (the call fan-out,
//! `calls/fanout.rs`) passes the mark it took when its event happened, so
//! the event never reaches a subscription made after it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use re_ofscp_types::{Actor, Authority};
use tokio::sync::{Notify, mpsc};

use super::protocol::{Close, close};
use crate::registrable::registrable_group;

/// A connection's id, unique in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

impl std::fmt::Display for ConnId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ws{}", self.0)
    }
}

/// A connection's side that other tasks talk to: its outbound queue and
/// its close request.
#[derive(Debug)]
pub struct ConnShared {
    events: mpsc::Sender<Arc<str>>,
    close: Mutex<Option<Close>>,
    wake: Notify,
}

impl ConnShared {
    /// Ask the connection to close with `close`. The first request wins.
    pub fn close(&self, close: Close) {
        let mut slot = self.close.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(close);
            drop(slot);
            // Both halves of the connection wait on this.
            self.wake.notify_waiters();
        }
    }

    /// The close requested, if any.
    pub fn closing(&self) -> Option<Close> {
        *self.close.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves once a close has been requested.
    pub async fn closed(&self) -> Close {
        loop {
            // Registered before the check, so a close between the check and
            // the wait is not missed (`notify_waiters` keeps no permit).
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(c) = self.closing() {
                return c;
            }
            notified.await;
        }
    }

    /// Queue `text` for the client, never waiting. A full queue closes the
    /// connection (`1013`); a closed one (the connection ended) drops it.
    pub fn deliver(&self, text: Arc<str>) {
        if let Err(mpsc::error::TrySendError::Full(_)) = self.events.try_send(text) {
            self.close(Close::abandon(close::TRY_AGAIN, "client is not keeping up"));
        }
    }
}

/// A connection just admitted.
#[derive(Debug)]
pub struct Admitted {
    /// Its id.
    pub id: ConnId,
    /// Its shared side.
    pub shared: Arc<ConnShared>,
    /// Its outbound queue, for its writer.
    pub events: mpsc::Receiver<Arc<str>>,
}

/// Connection and subscription caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Live connections in all.
    pub max_connections: usize,
    /// Live connections from one client (its rate-limit key), counted from
    /// the upgrade on, so unauthenticated sockets count too.
    pub per_client: usize,
    /// Authenticated connections of one actor.
    pub per_actor: usize,
    /// Authenticated connections of remote actors whose providers share a
    /// registrable domain (ICANN section, as the replay quotas group).
    pub per_remote_group: usize,
    /// Subscriptions on one connection. Only channels the actor can read
    /// count towards it (§7.1 *Subscriptions*), so [`Registry::grant`]
    /// applies it, after the access checks. [`Registry::hold_new`] also
    /// refuses, before any check, a `subscribe` naming more distinct
    /// channels than the whole cap (lost-conn/ofscp#29): they could not fit
    /// even on an empty connection. A list within the cap but beyond the
    /// room left is let through, since only its readable channels count.
    pub max_subscriptions: usize,
    /// Presence subscriptions (§7.5) on one connection. Only users the
    /// provider accepts count, all or none, as for channels; a
    /// `presence.subscribe` naming more distinct users than the whole cap
    /// is refused before any is looked up (docs/decisions/0037).
    pub max_presence_subscriptions: usize,
    /// Events queued for one connection.
    pub outbound_queue: usize,
    /// Events kept for one held subscription.
    pub held_max: usize,
}

/// Why a connection was not admitted or authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The provider is shutting down.
    ShuttingDown,
    /// The provider holds its cap of connections.
    Full,
    /// This client holds its cap.
    Client,
    /// This actor holds its cap.
    Actor,
    /// Remote providers under this registrable domain hold their cap.
    Group,
}

/// Whose subscriptions an access change concerns (§7.1 "Losing access").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessChange {
    /// These topics (channels): their tier, `view`, or existence changed.
    Topics(Vec<String>),
    /// This actor: a membership or role changed.
    Actor(Actor),
    /// Everything (a group-wide change, or the periodic sweep).
    All,
}

/// A subscription held for a re-check, to be released or dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The connection.
    pub conn: ConnId,
    /// Its actor.
    pub actor: Actor,
    /// The topic.
    pub topic: String,
    /// The subscription's generation.
    pub generation: u64,
}

/// A subscription [`Registry::hold_new`] held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    /// It was created by this hold: not acknowledged to the client yet.
    pub fresh: bool,
    /// Its generation.
    pub generation: u64,
}

/// A `subscribe` would take its connection past
/// [`Limits::max_subscriptions`]: [`Registry::hold_new`] held, or
/// [`Registry::grant`] granted, none of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverCap;

/// What [`Registry::end`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// No such subscription (of that generation): nothing changed.
    Missing,
    /// It was still waiting for its first grant, so the client never had
    /// it; the `subscribe` that made it reports it.
    Pending,
    /// An acknowledged subscription ended.
    Active,
}

/// A point in the order subscriptions are made ([`Registry::mark`]): a
/// subscription is *before* a mark when it was made (held) before the
/// mark was taken, whether or not it has been acknowledged yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubMark(u64);

/// The subscriptions an undeliverable event concerns
/// ([`Registry::close_missed`]).
#[derive(Debug, Clone, Copy)]
pub enum Topics<'a> {
    /// Those to these topics.
    These(&'a [String]),
    /// Those to any channel, when which channels the event was on is
    /// unknown. A direct conversation's topic (`dm_…`) is never one: no
    /// group's event is published on it, so its subscribers miss nothing.
    Channels,
}

#[derive(Debug)]
struct Sub {
    include: Option<Arc<HashSet<String>>>,
    holds: u32,
    held: Vec<Arc<str>>,
    generation: u64,
    /// Not acknowledged yet: its `subscribe` is still checking it.
    pending: bool,
}

#[derive(Debug)]
struct Conn {
    shared: Arc<ConnShared>,
    client: String,
    actor: Option<Actor>,
    key_id: Option<String>,
    /// Acknowledged with `authenticated` ([`Registry::confirm`]): only a
    /// confirmed connection makes its actor online (§7.5).
    confirmed: bool,
    group: Option<String>,
    subs: HashMap<String, Sub>,
    /// Presence subscriptions (§7.5), by subject, with the presence last
    /// sent for each (serialized), so an unchanged one is not sent again.
    presence: HashMap<Actor, Option<Arc<str>>>,
}

#[derive(Debug)]
struct State {
    accepting: bool,
    next: u64,
    next_generation: u64,
    conns: HashMap<ConnId, Conn>,
    by_actor: HashMap<Actor, HashSet<ConnId>>,
    /// Confirmed connections, by actor: who is online.
    online: HashMap<Actor, usize>,
    by_client: HashMap<String, usize>,
    by_group: HashMap<String, usize>,
    by_topic: HashMap<String, HashSet<ConnId>>,
    /// Presence subscribers, by subject.
    by_subject: HashMap<Actor, HashSet<ConnId>>,
}

/// The live connections of one provider.
#[derive(Debug)]
pub struct Registry {
    limits: Limits,
    local: Authority,
    state: Mutex<State>,
}

fn decrement(map: &mut HashMap<String, usize>, key: &str) {
    if let Some(n) = map.get_mut(key) {
        *n -= 1;
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl Registry {
    /// An empty registry for the provider `local`.
    pub fn new(limits: Limits, local: Authority) -> Self {
        Self {
            limits,
            local,
            state: Mutex::new(State {
                accepting: true,
                next: 1,
                next_generation: 1,
                conns: HashMap::new(),
                by_actor: HashMap::new(),
                online: HashMap::new(),
                by_client: HashMap::new(),
                by_group: HashMap::new(),
                by_topic: HashMap::new(),
                by_subject: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The caps.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Admit a new connection from `client` (before the upgrade), or say
    /// why not.
    pub fn admit(&self, client: &str) -> Result<Admitted, Refused> {
        let mut s = self.lock();
        if !s.accepting {
            return Err(Refused::ShuttingDown);
        }
        if s.conns.len() >= self.limits.max_connections {
            return Err(Refused::Full);
        }
        if s.by_client.get(client).copied().unwrap_or(0) >= self.limits.per_client {
            return Err(Refused::Client);
        }
        let id = ConnId(s.next);
        s.next += 1;
        let (tx, rx) = mpsc::channel(self.limits.outbound_queue.max(1));
        let shared = Arc::new(ConnShared {
            events: tx,
            close: Mutex::new(None),
            wake: Notify::new(),
        });
        *s.by_client.entry(client.to_owned()).or_default() += 1;
        s.conns.insert(
            id,
            Conn {
                shared: shared.clone(),
                client: client.to_owned(),
                actor: None,
                key_id: None,
                confirmed: false,
                group: None,
                subs: HashMap::new(),
                presence: HashMap::new(),
            },
        );
        Ok(Admitted {
            id,
            shared,
            events: rx,
        })
    }

    /// Record that connection `id` authenticated as `actor` with `key_id`,
    /// unless the actor or its provider's group is at its cap.
    pub fn authenticate(&self, id: ConnId, actor: &Actor, key_id: &str) -> Result<(), Refused> {
        let mut s = self.lock();
        let s = &mut *s;
        let Some(conn) = s.conns.get_mut(&id) else {
            return Err(Refused::ShuttingDown);
        };
        if s.by_actor.get(actor).map_or(0, HashSet::len) >= self.limits.per_actor {
            return Err(Refused::Actor);
        }
        let group =
            (!actor.is_local_to(&self.local)).then(|| registrable_group(actor.domain().as_str()));
        if let Some(g) = &group
            && s.by_group.get(g).copied().unwrap_or(0) >= self.limits.per_remote_group
        {
            return Err(Refused::Group);
        }
        if let Some(g) = &group {
            *s.by_group.entry(g.clone()).or_default() += 1;
        }
        s.by_actor.entry(actor.clone()).or_default().insert(id);
        conn.actor = Some(actor.clone());
        conn.key_id = Some(key_id.to_owned());
        conn.group = group;
        Ok(())
    }

    /// Confirm connection `id`'s authentication and deliver `ack` (its
    /// `authenticated`) under the lock: from now on its actor is online.
    /// Until then a registered connection is reachable by revocations and
    /// caps but does not count as live, so a handshake that fails after
    /// [`Registry::authenticate`] (a key revoked meanwhile, a federation
    /// denial) never shows its actor online nor ends with `lastSeen`.
    /// `false` when the connection is gone or never authenticated.
    pub fn confirm(&self, id: ConnId, ack: Arc<str>) -> bool {
        let mut s = self.lock();
        let s = &mut *s;
        let Some(conn) = s.conns.get_mut(&id) else {
            return false;
        };
        let Some(actor) = &conn.actor else {
            return false;
        };
        if !conn.confirmed {
            conn.confirmed = true;
            *s.online.entry(actor.clone()).or_default() += 1;
        }
        conn.shared.deliver(ack);
        true
    }

    /// Forget connection `id` and everything indexed under it. Returns
    /// its actor, if it had authenticated, and whether that was the
    /// actor's last confirmed connection (so they are now offline).
    pub fn remove(&self, id: ConnId) -> Option<(Actor, bool)> {
        let mut s = self.lock();
        let conn = s.conns.remove(&id)?;
        decrement(&mut s.by_client, &conn.client);
        if let Some(g) = &conn.group {
            decrement(&mut s.by_group, g);
        }
        let mut last = false;
        if let Some(actor) = &conn.actor {
            if let Some(ids) = s.by_actor.get_mut(actor) {
                ids.remove(&id);
                if ids.is_empty() {
                    s.by_actor.remove(actor);
                }
            }
            if conn.confirmed
                && let Some(n) = s.online.get_mut(actor)
            {
                *n -= 1;
                if *n == 0 {
                    s.online.remove(actor);
                    last = true;
                }
            }
        }
        for topic in conn.subs.keys() {
            unindex(&mut s.by_topic, topic, id);
        }
        for subject in conn.presence.keys() {
            unindex(&mut s.by_subject, subject, id);
        }
        conn.actor.map(|actor| (actor, last))
    }

    /// Whether `actor` has at least one authenticated connection
    /// (confirmed or still finishing its handshake).
    pub fn is_connected(&self, actor: &Actor) -> bool {
        self.lock()
            .by_actor
            .get(actor)
            .is_some_and(|ids| !ids.is_empty())
    }

    /// The first actor with at least one authenticated connection for
    /// which `matches` holds. `matches` runs under the registry's lock, so
    /// it must be cheap and must not touch the registry.
    pub fn find_connected(&self, mut matches: impl FnMut(&Actor) -> bool) -> Option<Actor> {
        self.lock()
            .by_actor
            .iter()
            .find(|(actor, ids)| !ids.is_empty() && matches(actor))
            .map(|(actor, _)| actor.clone())
    }

    /// Whether `actor` has at least one confirmed connection: whether
    /// they are online (§7.5).
    pub fn is_online(&self, actor: &Actor) -> bool {
        self.lock().online.contains_key(actor)
    }

    /// Whether `actor` has a confirmed connection authenticated with the
    /// device key `key_id`: whether that device is online, and so is sent
    /// `call.ring` rather than a ring push (§9.7, §10.3).
    pub fn is_key_online(&self, actor: &Actor, key_id: &str) -> bool {
        let s = self.lock();
        s.by_actor.get(actor).into_iter().flatten().any(|id| {
            s.conns
                .get(id)
                .is_some_and(|c| c.confirmed && c.key_id.as_deref() == Some(key_id))
        })
    }

    /// Queue `text` for every authenticated connection of `actor`.
    pub fn send_to_actor(&self, actor: &Actor, text: &Arc<str>) {
        let s = self.lock();
        for id in s.by_actor.get(actor).into_iter().flatten() {
            if let Some(conn) = s.conns.get(id) {
                conn.shared.deliver(text.clone());
            }
        }
    }

    /// Queue `text` for every confirmed connection of `actor`: those that
    /// were sent `authenticated` ([`Registry::confirm`]).
    pub fn send_to_confirmed(&self, actor: &Actor, text: &Arc<str>) {
        let s = self.lock();
        for id in s.by_actor.get(actor).into_iter().flatten() {
            if let Some(conn) = s.conns.get(id)
                && conn.confirmed
            {
                conn.shared.deliver(text.clone());
            }
        }
    }

    /// Close the connections of `actor`: those authenticated with `key_id`,
    /// or all of them. Returns how many.
    pub fn close_actor(&self, actor: &Actor, key_id: Option<&str>, close: Close) -> usize {
        let s = self.lock();
        let mut n = 0;
        for id in s.by_actor.get(actor).into_iter().flatten() {
            let Some(conn) = s.conns.get(id) else {
                continue;
            };
            if key_id.is_none_or(|k| conn.key_id.as_deref() == Some(k)) {
                conn.shared.close(close);
                n += 1;
            }
        }
        n
    }

    /// The shared side of connection `id`, if it is live.
    pub fn shared(&self, id: ConnId) -> Option<Arc<ConnShared>> {
        self.lock().conns.get(&id).map(|c| c.shared.clone())
    }

    /// Refuse new connections from now on, and close every live one.
    pub fn close_all(&self, close: Close) {
        let mut s = self.lock();
        s.accepting = false;
        for conn in s.conns.values() {
            conn.shared.close(close);
        }
    }

    /// Live connections.
    pub fn len(&self) -> usize {
        self.lock().conns.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Drop `id` from the index entry `key`, and the entry once empty.
fn unindex<K, Q>(index: &mut HashMap<K, HashSet<ConnId>>, key: &Q, id: ConnId)
where
    K: std::borrow::Borrow<Q> + std::hash::Hash + Eq,
    Q: std::hash::Hash + Eq + ?Sized,
{
    if let Some(ids) = index.get_mut(key) {
        ids.remove(&id);
        if ids.is_empty() {
            index.remove(key);
        }
    }
}

#[path = "registry_presence.rs"]
mod presence;
pub use presence::ShownPresence;
#[path = "registry_subs.rs"]
mod subs;

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
