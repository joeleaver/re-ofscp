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
/// Most rings remembered; past it the oldest are forgotten first.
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

#[derive(Debug, Default)]
struct Ledger {
    rings: HashMap<LocalId, Ring>,
    /// The rings in the order they started, with when each may be
    /// forgotten.
    order: VecDeque<(Instant, LocalId)>,
}

impl Ledger {
    /// Forget the rings past their time at `now`, and the oldest beyond
    /// [`MAX_RINGS`].
    fn prune(&mut self, now: Instant) {
        while let Some((forget_at, call)) = self.order.front() {
            if *forget_at > now && self.order.len() < MAX_RINGS {
                break;
            }
            self.rings.remove(call);
            self.order.pop_front();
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
        {
            let mut ledger = self.ledger();
            ledger.prune(now);
            ledger.order.push_back((until + RETAIN, call.clone()));
            ledger.rings.insert(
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
            );
        }
        self.offer(CALL_KIND, &ring.callee, &ring.dm_id, &call);
    }

    /// `call`'s ring ended with `outcome` (§9.7): offer the ring-ended
    /// push (which goes only to the subscriptions its ring push reached),
    /// and for a missed or cancelled ring make the `missedCall` entry and
    /// offer its push, off this thread. Never waits.
    pub(super) fn ended(&self, call: LocalId, outcome: RingOutcome) {
        let Some(ring) = ({
            let mut ledger = self.ledger();
            ledger.rings.get_mut(&call).map(|ring| {
                ring.outcome = Some(outcome);
                ring.clone()
            })
        }) else {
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
    async fn the_ledger_forgets_rings_past_their_time_and_beyond_its_bound() {
        let now = Instant::now();
        let mut ledger = Ledger::default();
        for n in 0..3 {
            let at = now + Duration::from_secs(n);
            ledger.order.push_back((at, id(n as usize)));
            ledger.rings.insert(id(n as usize), ring(at));
        }
        ledger.prune(now + Duration::from_secs(1));
        assert_eq!(ledger.rings.len(), 1);
        assert!(ledger.rings.contains_key(&id(2)));
        let far = now + Duration::from_secs(3600);
        for n in 3..MAX_RINGS + 5 {
            ledger.order.push_back((far, id(n)));
            ledger.rings.insert(id(n), ring(far));
        }
        ledger.prune(now);
        assert!(ledger.rings.len() < MAX_RINGS);
        assert!(!ledger.rings.contains_key(&id(3)));
        assert!(ledger.rings.contains_key(&id(MAX_RINGS + 4)));
    }
}
