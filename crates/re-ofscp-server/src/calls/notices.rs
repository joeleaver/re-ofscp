//! What a direct call's ring tells the callee outside their connections
//! (§9.7, §10.1, §10.3; docs/decisions/0028, *Direct calls*, *Delivery*
//! stage 5b): the ring push, the ring-ended push, and for a ring that
//! ended `missed` or `cancelled` the `missedCall` feed entry and its push.
//!
//! The call machine reports each ring's start and end
//! ([`super::Effect::RingStarted`], [`super::Effect::RingEnded`]); the hub
//! hands them here under the book's lock, and nothing here waits there.
//! [`RingNotices`] keeps a short ledger of rings in memory (calls are in
//! memory too): who rang whom, whether it still rings, which of the
//! callee's subscriptions were sent its ring push, and its `missedCall`
//! entry. Pushes are offered to [`Push`], which asks this what each says
//! just before every attempt (`notices_push.rs`).
//!
//! **No disclosure** (security requirements 7 and 9). A ring push, a
//! `missedCall` entry and a missed-call push are each made only where the
//! caller's DM would be delivered to the callee *at that moment* as an
//! accepted conversation's: the ring check (`dms/ring.rs`, through
//! [`RingGate`]) is made again before the entry is written and before
//! every push attempt, so a block, a decline or narrowed DM settings made
//! after the ring started stop them. A ring-ended push goes only to the
//! subscriptions that were sent the ring push, which already passed that
//! check, and says nothing they were not told; it is sent whatever the
//! callee did since, so a phone that is ringing stops.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use ofscp_core::{Actor, Authority, DmId, LocalId};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::time::Instant;

use super::RingCheck;
use super::events::RingOutcome;
use super::ringing::RingGate;
use crate::notifications::Notifications;
use crate::notifications::missed_call::MissedCall;
use crate::privacy::Liveness as _;
use crate::push::{CALL_ENDED_KIND, CALL_KIND, Job, MISSED_CALL_KIND, Push, Source};
use crate::signing::Clock;
use crate::ws::Hub;

/// How long a ring is remembered after it could last have rung: time for
/// its ring-ended and missed-call pushes to wait their turn and be tried.
/// A push whose ring is forgotten is not sent.
const RETAIN: Duration = Duration::from_secs(10 * 60);
/// Most rings remembered before ended ones are forgotten early, oldest
/// ended first. A ring that still rings is never forgotten for room
/// (docs/decisions/0028, **Pushes and missed calls**).
const MAX_RINGS: usize = 10_000;

/// One ring, as the ledger holds it.
#[derive(Debug, Clone)]
pub(super) struct Ring {
    /// Its conversation.
    pub dm_id: DmId,
    /// Who rang.
    pub caller: Actor,
    /// Who was rung.
    pub callee: Actor,
    /// Whether it is a video call.
    pub video: bool,
    /// How long it rings.
    pub rings_for: Duration,
    /// When it stops ringing at the latest.
    pub until: Instant,
    /// How it ended; `None` while it rings.
    pub outcome: Option<RingOutcome>,
    /// The callee's subscriptions that were sent its ring push.
    pub rung: HashSet<String>,
    /// Its `missedCall` entry, once made.
    pub entry: Option<String>,
}

/// The rings remembered.
///
/// Each is forgotten [`RETAIN`] after it could last have rung. Past
/// [`MAX_RINGS`], ended rings are forgotten early, the first to end first:
/// their ring-ended and missed-call pushes, if still to be sent, are then
/// not sent (their `missedCall` entries are made all the same, from the
/// copy [`RingNotices::ended`] took). A ring that still rings is never
/// forgotten for room, so its end always finds it: each is a call the
/// call machine holds in memory too, ending within its ring time, so the
/// ledger adds one record to each of those and no bound of its own.
#[derive(Debug, Default)]
struct Ledger {
    rings: HashMap<LocalId, Ring>,
    /// The rings in the order they started, with when each may be
    /// forgotten. May name rings already forgotten.
    order: VecDeque<(Instant, LocalId)>,
    /// The rings that ended, in the order they ended. May name rings
    /// already forgotten.
    ended: VecDeque<LocalId>,
    /// Ended rings forgotten early for room.
    evicted: u64,
    /// Rings started while the ledger held [`MAX_RINGS`] that still rang.
    beyond: u64,
}

impl Ledger {
    /// Remember `ring` (the call `call`), started at `now`.
    fn start(&mut self, call: LocalId, ring: Ring, now: Instant) {
        self.prune(now);
        if self.rings.len() >= MAX_RINGS {
            self.beyond += 1;
            if self.beyond.is_power_of_two() {
                tracing::warn!(
                    beyond = self.beyond,
                    "the ring ledger holds only rings still ringing; it grows past its bound"
                );
            }
        }
        self.order.push_back((ring.until + RETAIN, call.clone()));
        self.rings.insert(call, ring);
    }

    /// `call`'s ring ended with `outcome`: it as it now stands, if it is
    /// remembered.
    fn end(&mut self, call: &LocalId, outcome: RingOutcome) -> Option<Ring> {
        let ring = self.rings.get_mut(call)?;
        if ring.outcome.is_none() {
            self.ended.push_back(call.clone());
        }
        ring.outcome = Some(outcome);
        Some(ring.clone())
    }

    /// Forget the rings past their time at `now`, and ended ones, the
    /// first to end first, until there is room for one more.
    fn prune(&mut self, now: Instant) {
        while self.order.front().is_some_and(|(at, _)| *at <= now) {
            if let Some((_, call)) = self.order.pop_front() {
                self.rings.remove(&call);
            }
        }
        while self.rings.len() >= MAX_RINGS {
            let Some(call) = self.ended.pop_front() else {
                break;
            };
            if self.rings.remove(&call).is_some() {
                self.evicted += 1;
                if self.evicted.is_power_of_two() {
                    tracing::warn!(
                        evicted = self.evicted,
                        "the ring ledger is full; ended rings are forgotten early, and their \
                         pushes still to be sent are not sent"
                    );
                }
            }
        }
        // Names of forgotten rings, dropped once they are most of a queue.
        let rings = &self.rings;
        if self.order.len() > 2 * rings.len() + 64 {
            self.order.retain(|(_, call)| rings.contains_key(call));
        }
        if self.ended.len() > 2 * rings.len() + 64 {
            self.ended.retain(|call| rings.contains_key(call));
        }
    }
}

/// What [`RingNotices`] is built from.
pub struct NoticeParts {
    /// The ring check, as for a DM delivery: the DM layer.
    pub gate: Weak<dyn RingGate>,
    /// The notification feed, where `missedCall` entries go.
    pub feed: Arc<Notifications>,
    /// Web Push, when it is offered.
    pub push: Option<Arc<Push>>,
    /// The WebSocket hub: whose devices are connected.
    pub ws: Weak<Hub>,
    /// This provider.
    pub home: Authority,
    /// The clock, for entries' `createdAt`.
    pub clock: Arc<dyn Clock>,
    /// Where the entries are made.
    pub runtime: Handle,
}

/// A direct call's pushes and `missedCall` entries (module docs).
pub struct RingNotices {
    me: Weak<RingNotices>,
    gate: Weak<dyn RingGate>,
    pub(super) feed: Arc<Notifications>,
    push: Option<Arc<Push>>,
    pub(super) ws: Weak<Hub>,
    pub(super) home: Authority,
    clock: Arc<dyn Clock>,
    runtime: Handle,
    ledger: Mutex<Ledger>,
    /// `missedCall` entries still being made.
    making: watch::Sender<usize>,
}

impl std::fmt::Debug for RingNotices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingNotices").finish_non_exhaustive()
    }
}

impl RingNotices {
    /// Notices made of `parts`, the source of Web Push's call pushes.
    pub fn new(parts: NoticeParts) -> Arc<Self> {
        // Built only where direct calls are hosted.
        parts.feed.hosts_direct_calls();
        let notices = Arc::new_cyclic(|me: &Weak<Self>| Self {
            me: me.clone(),
            gate: parts.gate,
            feed: parts.feed,
            push: parts.push,
            ws: parts.ws,
            home: parts.home,
            clock: parts.clock,
            runtime: parts.runtime,
            ledger: Mutex::new(Ledger::default()),
            making: watch::Sender::new(0),
        });
        if let Some(push) = &notices.push {
            let source: Arc<dyn Source> = notices.clone();
            push.attach_calls(Arc::downgrade(&source));
        }
        notices
    }

    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `call`'s ring as it stands, if it is remembered.
    pub(super) fn ring(&self, call: &LocalId) -> Option<Ring> {
        self.ledger().rings.get(call).cloned()
    }

    /// Change `call`'s ring with `f`, if it is remembered.
    pub(super) fn update(&self, call: &LocalId, f: impl FnOnce(&mut Ring)) {
        if let Some(ring) = self.ledger().rings.get_mut(call) {
            f(ring);
        }
    }

    /// `call` started ringing `callee` (§9.7): remember it, and offer the
    /// ring push, which goes to the callee's devices with no live
    /// connection. Never waits.
    pub(super) fn started(&self, call: LocalId, ring: StartedRing) {
        let now = Instant::now();
        let until = now + ring.rings_for;
        self.ledger().start(
            call.clone(),
            Ring {
                dm_id: ring.dm_id.clone(),
                caller: ring.caller,
                callee: ring.callee.clone(),
                video: ring.video,
                rings_for: ring.rings_for,
                until,
                outcome: None,
                rung: HashSet::new(),
                entry: None,
            },
            now,
        );
        self.offer(CALL_KIND, &ring.callee, &ring.dm_id, &call);
    }

    /// `call`'s ring ended with `outcome` (§9.7): offer the ring-ended
    /// push (which goes only to the subscriptions its ring push reached),
    /// and for a missed or cancelled ring make the `missedCall` entry and
    /// offer its push, off this thread. Never waits.
    pub(super) fn ended(&self, call: LocalId, outcome: RingOutcome) {
        let ended = self.ledger().end(&call, outcome);
        let Some(ring) = ended else {
            // Forgotten only past its time, long after it could ring.
            tracing::warn!(call = %call, "a ring ended that the ledger no longer holds");
            return;
        };
        // Offered whether or not the ring push has been sent yet: they
        // share a lane, so this one's turn comes after that one's.
        self.offer(CALL_ENDED_KIND, &ring.callee, &ring.dm_id, &call);
        if !outcome.is_missed_call() {
            return;
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        self.making.send_modify(|n| *n += 1);
        self.runtime.spawn(async move {
            // Counted down however the task ends.
            let _made = Made(&me.making);
            me.missed(call, ring).await;
        });
    }

    /// Wait until every `missedCall` entry owed so far has been made or
    /// given up on (tests, and graceful shutdown).
    pub async fn flush(&self) {
        let mut rx = self.making.subscribe();
        // The sender lives as long as `self`, so this cannot fail.
        let _ = rx.wait_for(|n| *n == 0).await;
    }

    /// Make the `missedCall` entry of `ring` (the call `call`) if the
    /// caller's DM would be delivered to the callee now, then offer its
    /// push to a callee with no live connection.
    async fn missed(&self, call: LocalId, ring: Ring) {
        if !self.would_deliver(&ring).await {
            return;
        }
        let entry = MissedCall {
            callee: &ring.callee,
            caller: &ring.caller,
            call_id: &call,
            video: ring.video,
            now: self.clock.now().unix_timestamp(),
        };
        let stored = match self.feed.add_missed_call(&entry).await {
            Ok(Some(stored)) => stored,
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, call = %call, "making a missedCall entry failed");
                return;
            }
        };
        self.update(&call, |r| r.entry = Some(stored.id));
        if !self.is_online(&ring.callee) {
            self.offer(MISSED_CALL_KIND, &ring.callee, &ring.dm_id, &call);
        }
    }

    /// Whether `ring`'s caller may ring its callee now: whether the
    /// caller's DM would be delivered to the callee as an accepted
    /// conversation's (`dms/ring.rs`). `false` when that cannot be told.
    pub(super) async fn would_deliver(&self, ring: &Ring) -> bool {
        let Some(gate) = self.gate.upgrade() else {
            return false;
        };
        match gate
            .check(&ring.caller, &ring.dm_id, Some(&ring.callee))
            .await
        {
            Ok(RingCheck::Callee(callee)) => callee == ring.callee,
            Ok(_) => false,
            Err(e) => {
                tracing::warn!(error = %e, "a ring's DM check failed; nothing is sent");
                false
            }
        }
    }

    /// Whether `actor` has a live connection here (§7.5).
    pub(super) fn is_online(&self, actor: &Actor) -> bool {
        self.ws.upgrade().is_some_and(|ws| ws.is_connected(actor))
    }

    /// Offer a push of `kind` about `call` to `owner`, if Web Push is on.
    fn offer(&self, kind: &'static str, owner: &Actor, dm_id: &DmId, call: &LocalId) {
        if let Some(push) = &self.push {
            push.offer(Job {
                owner: owner.clone(),
                kind,
                channel_id: dm_id.to_string(),
                group_id: String::new(),
                message_id: call.to_string(),
            });
        }
    }
}

/// Counts one `missedCall` entry's making down when dropped.
struct Made<'a>(&'a watch::Sender<usize>);

impl Drop for Made<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// A ring that started, as [`RingNotices::started`] takes it.
#[derive(Debug, Clone)]
pub struct StartedRing {
    /// Its conversation.
    pub dm_id: DmId,
    /// Who rang.
    pub caller: Actor,
    /// Who is rung.
    pub callee: Actor,
    /// Whether it is a video call.
    pub video: bool,
    /// How long it rings.
    pub rings_for: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: usize) -> LocalId {
        LocalId::new(&format!("call_{n}")).unwrap()
    }

    fn ring(until: Instant) -> Ring {
        let a = Actor::parse_canonical("alice@a.example").unwrap();
        let b = Actor::parse_canonical("bob@a.example").unwrap();
        Ring {
            dm_id: DmId::derive(&a, &b),
            caller: a,
            callee: b,
            video: false,
            rings_for: Duration::from_secs(45),
            until,
            outcome: None,
            rung: HashSet::new(),
            entry: None,
        }
    }

    #[tokio::test]
    async fn the_ledger_forgets_rings_past_their_time() {
        let now = Instant::now();
        let mut ledger = Ledger::default();
        for n in 0..3 {
            let until = now + Duration::from_secs(n);
            ledger.start(id(n as usize), ring(until), now);
        }
        ledger.prune(now + RETAIN + Duration::from_secs(1));
        assert_eq!(ledger.rings.len(), 1);
        assert!(ledger.rings.contains_key(&id(2)));
        // Ringing or not.
        ledger.end(&id(2), RingOutcome::Missed);
        ledger.prune(now + RETAIN + Duration::from_secs(2));
        assert!(ledger.rings.is_empty());
        assert_eq!(ledger.evicted, 0);
    }

    /// Full, the ledger forgets ended rings first, the first to end first,
    /// and never a ring that still rings: its end finds it, so its
    /// ring-ended push and missed call are owed as ever.
    #[tokio::test]
    async fn a_full_ledger_forgets_ended_rings_never_ringing_ones() {
        let now = Instant::now();
        let until = now + Duration::from_secs(45);
        let mut ledger = Ledger::default();
        // The oldest rings still ring; later ones ended, in reverse order.
        for n in 0..MAX_RINGS {
            ledger.start(id(n), ring(until), now);
        }
        for n in (100..200).rev() {
            assert!(ledger.end(&id(n), RingOutcome::Answered).is_some());
        }
        for n in MAX_RINGS..MAX_RINGS + 10 {
            ledger.start(id(n), ring(until), now);
        }
        assert_eq!(ledger.rings.len(), MAX_RINGS);
        assert_eq!(ledger.evicted, 10);
        // The first ten to end: 199 down to 190.
        for n in 190..200 {
            assert!(!ledger.rings.contains_key(&id(n)), "{n}");
        }
        assert!(ledger.rings.contains_key(&id(189)));
        for n in 0..100 {
            let ended = ledger.end(&id(n), RingOutcome::Missed);
            assert!(ended.is_some(), "ringing {n} was kept");
        }
        assert_eq!(ledger.beyond, 0);
    }

    /// With only rings still ringing, the ledger goes past its bound
    /// rather than lose one, and counts it.
    #[tokio::test]
    async fn a_ledger_of_ringing_rings_grows_past_its_bound() {
        let now = Instant::now();
        let until = now + Duration::from_secs(45);
        let mut ledger = Ledger::default();
        for n in 0..MAX_RINGS + 3 {
            ledger.start(id(n), ring(until), now);
        }
        assert_eq!(ledger.rings.len(), MAX_RINGS + 3);
        assert_eq!((ledger.evicted, ledger.beyond), (0, 3));
        assert!(ledger.end(&id(0), RingOutcome::Missed).is_some());
        // Once rings end, room is made from them again.
        ledger.start(id(MAX_RINGS + 3), ring(until), now);
        assert_eq!(ledger.evicted, 1);
        assert!(!ledger.rings.contains_key(&id(0)));
    }
}
