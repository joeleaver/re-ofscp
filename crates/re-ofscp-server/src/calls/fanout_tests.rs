//! The fan-out queue and the worker's delivery step (`fanout.rs`), driven
//! against a real registry: the bound, the ordering mark, and closing the
//! subscribers of an event that could not be delivered.

use std::collections::HashSet;
use std::sync::Arc;

use re_ofscp_types::{Actor, Authority};
use tokio::sync::mpsc;

use super::*;
use crate::calls::test_support::{Harness, VOICE, t};
use crate::ws::protocol::close;
use crate::ws::{Admitted, Limits};

const CHANNEL: &str = "c";

fn job_at(n: usize, mark: SubMark) -> FanOut {
    FanOut {
        group_id: LocalId::new("g").unwrap(),
        channel_id: LocalId::new(CHANNEL).unwrap(),
        call: None,
        kind: "call.participant".to_owned(),
        text: Arc::from(n.to_string()),
        skip: Vec::new(),
        mark,
        step: n as u64,
    }
}

fn job(n: usize) -> FanOut {
    job_at(n, Registry::new(limits(), local()).mark())
}

fn limits() -> Limits {
    Limits {
        max_connections: 16,
        per_client: 16,
        per_actor: 16,
        per_remote_group: 16,
        max_subscriptions: 4,
        max_presence_subscriptions: 4,
        outbound_queue: 16,
        held_max: 16,
    }
}

fn local() -> Authority {
    Authority::parse_canonical("a.example").unwrap()
}

/// A connected client of `who`, subscribed to the channel (keeping only
/// `only` events if given).
struct Client {
    id: ConnId,
    admitted: Admitted,
}

impl Client {
    fn new(r: &Registry, who: &str, only: Option<&str>) -> Self {
        let admitted = r.admit(who).unwrap();
        let id = admitted.id;
        let actor = Actor::parse_canonical(who).unwrap();
        r.authenticate(id, &actor, "k").unwrap();
        let include = only.map(|k| Arc::new(HashSet::from([k.to_owned()])));
        let topic = CHANNEL.to_owned();
        let hold = r.hold_new(id, std::slice::from_ref(&topic), include.clone());
        let generation = hold.unwrap().unwrap()[0].generation;
        r.grant(id, &[(topic, generation)], include, |_| Vec::new())
            .unwrap();
        Self { id, admitted }
    }

    fn received(&mut self) -> Vec<String> {
        let rx: &mut mpsc::Receiver<Arc<str>> = &mut self.admitted.events;
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|t| t.to_string())
            .collect()
    }

    fn closed(&self) -> Option<u16> {
        self.admitted.shared.closing().map(|c| c.code)
    }
}

/// The hub's queue is bounded at `FANOUT_QUEUE`, and a push past it is
/// refused at once rather than waiting or growing the queue.
#[test]
fn the_queue_is_bounded_and_drops_past_it() {
    let (queue, mut rx) = FanOutQueue::new();
    assert_eq!(rx.max_capacity(), FANOUT_QUEUE);
    for n in 0..FANOUT_QUEUE {
        assert!(matches!(queue.push(job(n)), Pushed::Queued), "{n} fits");
    }
    let refused = queue.push(job(FANOUT_QUEUE));
    assert!(
        matches!(&refused, Pushed::Full(j) if *j.text == *FANOUT_QUEUE.to_string()),
        "past the bound is handed back"
    );
    assert_eq!(rx.len(), FANOUT_QUEUE);
    // The queued ones keep their order; the dropped one is not among them.
    assert_eq!(&*rx.try_recv().unwrap().text, "0");
    assert!(
        matches!(queue.push(job(FANOUT_QUEUE + 1)), Pushed::Queued),
        "room again once drained"
    );
    let rest: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
        .map(|j| j.text.to_string())
        .collect();
    assert_eq!(rest.len(), FANOUT_QUEUE);
    assert!(!rest.contains(&FANOUT_QUEUE.to_string()));
    assert_eq!(rest.last(), Some(&(FANOUT_QUEUE + 1).to_string()));
}

#[test]
fn a_gone_worker_drops_without_waiting() {
    let (queue, rx) = FanOutQueue::with_capacity(1);
    drop(rx);
    assert!(matches!(queue.push(job(0)), Pushed::Gone));
}

/// The hub's queue-full branch: an event the full queue refuses closes,
/// with `1013`, exactly the connections it would have reached. The
/// participants (who got it directly), a subscriber whose `include` drops
/// it, and a subscription made after it are kept, and nothing waits.
#[test]
fn an_event_the_full_queue_refuses_closes_its_subscribers() {
    let r = Registry::new(limits(), local());
    let watcher = Client::new(&r, "ann@a.example", None);
    let participant = Client::new(&r, "mia@a.example", None);
    let filtered = Client::new(&r, "eve@a.example", Some("message.created"));
    let (queue, mut rx) = FanOutQueue::with_capacity(1);
    queue.offer(&r, job_at(0, r.mark()));
    let mut refused = job_at(1, r.mark());
    refused.skip = vec![participant.id];
    let later = Client::new(&r, "bob@a.example", None);
    queue.offer(&r, refused);

    assert_eq!(watcher.closed(), Some(close::TRY_AGAIN));
    assert_eq!(participant.closed(), None, "the participant has it");
    assert_eq!(filtered.closed(), None, "its include drops the event");
    assert_eq!(later.closed(), None, "subscribed after the event");
    assert_eq!(rx.len(), 1, "the refused event was not queued");
    assert_eq!(&*rx.try_recv().unwrap().text, "0");
}

/// Blocker: an event queued before its subscribers were closed for a
/// missed one must not reach the subscription the client made when it
/// reconnected (and re-read the snapshot): "mia joined" would then stick
/// with no "mia left" after it.
#[test]
fn a_queued_event_never_reaches_a_subscription_made_after_it() {
    let r = Registry::new(limits(), local());
    let calls = Harness::new().calls;
    let mut old = Client::new(&r, "ann@a.example", None);
    let (queue, mut rx) = FanOutQueue::with_capacity(1);
    queue.offer(&r, job_at(1, r.mark())); // mia joined
    queue.offer(&r, job_at(2, r.mark())); // mia left: the queue is full
    assert_eq!(old.closed(), Some(close::TRY_AGAIN));

    let mut fresh = Client::new(&r, "ann@a.example", None);
    let joined = rx.try_recv().unwrap();
    let readers = HashSet::from([old.id, fresh.id]);
    finish(
        &r,
        &calls,
        &mut Snapshots::default(),
        &joined,
        Some(&readers),
    );
    assert!(fresh.received().is_empty(), "older than the subscription");
    assert_eq!(old.received(), ["1"], "the old subscription was before it");

    // An event after the new subscription reaches it.
    finish(
        &r,
        &calls,
        &mut Snapshots::default(),
        &job_at(3, r.mark()),
        Some(&readers),
    );
    assert_eq!(fresh.received(), ["3"]);
}

/// Blocker: when who may read the channel cannot be read, the event goes
/// to no one, and every connection it would have reached is closed with
/// `1013`, so none misses it unaware. Participants, a subscriber whose
/// `include` drops it, and a subscription made after it are kept.
#[test]
fn an_event_whose_access_read_failed_closes_its_subscribers() {
    let r = Registry::new(limits(), local());
    let mut watcher = Client::new(&r, "ann@a.example", None);
    let skipped = Client::new(&r, "zed@a.example", None);
    let mut bound = Client::new(&r, "mia@a.example", None);
    let filtered = Client::new(&r, "eve@a.example", Some("message.created"));
    let mut harness = Harness::new();
    harness.enter("mia@a.example", bound.id.0, VOICE, t(0));

    let mut ended = job_at(1, r.mark());
    ended.skip = vec![skipped.id];
    ended.call = Some(LocalId::new("call_1").unwrap());
    let later = Client::new(&r, "bob@a.example", None);
    finish(&r, &harness.calls, &mut Snapshots::default(), &ended, None);

    assert!(watcher.received().is_empty(), "delivered to no one");
    assert_eq!(watcher.closed(), Some(close::TRY_AGAIN));
    assert_eq!(skipped.closed(), None, "got it directly");
    assert_eq!(bound.closed(), None, "a participant now");
    assert!(bound.received().is_empty());
    assert_eq!(filtered.closed(), None, "its include drops the event");
    assert_eq!(later.closed(), None, "subscribed after the event");
}

/// With the readers known, the event goes to them alone, less the
/// participants of its call.
#[test]
fn an_event_goes_to_its_readers_less_the_participants() {
    let r = Registry::new(limits(), local());
    let mut reader = Client::new(&r, "ann@a.example", None);
    let mut outsider = Client::new(&r, "eve@a.example", None);
    let mut bound = Client::new(&r, "mia@a.example", None);
    let mut harness = Harness::new();
    harness.enter("mia@a.example", bound.id.0, VOICE, t(0));
    let mut event = job_at(7, r.mark());
    event.call = Some(LocalId::new("call_1").unwrap());
    let readers = HashSet::from([reader.id, bound.id]);
    finish(
        &r,
        &harness.calls,
        &mut Snapshots::default(),
        &event,
        Some(&readers),
    );
    assert_eq!(reader.received(), ["7"]);
    assert!(outsider.received().is_empty(), "cannot read the channel");
    assert!(bound.received().is_empty(), "a participant");
    assert_eq!(outsider.closed(), None);
}

/// Blocker: a subscriber that was sent the call's snapshot after an event,
/// and has left the call again by the time the worker gets to the event,
/// does not get it: the snapshot already holds it, the events after it
/// came while the subscriber was a participant and are skipped for it, so
/// the late one would rewind its view ("mia left" after "mia rejoined").
#[test]
fn an_event_a_later_snapshot_covers_skips_a_former_participant() {
    let r = Registry::new(limits(), local());
    let calls = Harness::new().calls;
    let mut x = Client::new(&r, "ann@a.example", None);
    let mut snapshots = Snapshots::default();
    let channel = LocalId::new(CHANNEL).unwrap();
    let mut left = job_at(0, r.mark()); // mia left, queued
    left.step = snapshots.step();
    snapshots.sent(x.id, &channel); // x joins, then leaves the call
    let mut after = job_at(1, r.mark()); // a later event
    after.step = snapshots.step();
    let readers = HashSet::from([x.id]);

    finish(&r, &calls, &mut snapshots, &left, Some(&readers));
    assert!(x.received().is_empty(), "its snapshot already held it");
    finish(&r, &calls, &mut snapshots, &after, Some(&readers));
    assert_eq!(x.received(), ["1"], "a later event still reaches it");
    assert_eq!(x.closed(), None);
}

/// Blocker: the worker tells "nobody can read the channel" from "who can
/// read it is unknown": an access read that failed or never settled
/// closes the subscribers rather than dropping the event unseen.
#[test]
fn an_unsettled_or_failed_access_read_is_unknown_not_nobody() {
    assert_eq!(access(Ok(Some(HashSet::new()))), Access::Nobody);
    let some = HashSet::from([ConnId(4)]);
    assert_eq!(access(Ok(Some(some.clone()))), Access::Readers(some));
    assert!(matches!(access(Ok(None)), Access::Unknown(why) if why.contains("kept changing")));
    let failed = access(Err(DbError::Unavailable("down".to_owned())));
    assert!(matches!(failed, Access::Unknown(why) if why.contains("down")));
}
