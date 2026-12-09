//! The async shell around the call machine (§9; 0028, *Structure*).
//!
//! [`CallHub`] runs every machine step under the [`CallBook`]'s one lock
//! and applies the [`Effect`]s it returns before letting go:
//!
//! * **Audience** (§9.8; 0028, *Audience*). A channel call's event goes to
//!   each participant's bound connection at once, under the lock, and to
//!   the channel's other subscribers through the fan-out worker
//!   (`fanout.rs`), which reads their access afresh, delivers only to
//!   subscriptions older than the event, and closes with `1013` those it
//!   could not deliver to. A direct call's event goes to every confirmed
//!   connection of both parties (`ringing.rs` says why confirmed). A
//!   signal goes to the one connection its addressee is bound to.
//! * **Ordering** (0028, *Ordering*). Because a step's events are queued
//!   under the lock before its acknowledgement, and a connection's commands
//!   run one at a time, every peer sees `call.participant` `joined` before
//!   any `call.signal` from the new session.
//! * **Timers** (§9.3, §9.7). The grace and ring timers are tasks carrying
//!   the machine's `(call, session, generation)`; a stale one is a no-op
//!   in the machine.
//! * **ICE** (§9.4, §9.9). Each participation's `iceServers` are kept by
//!   session while it lasts, and revoked (best effort) when a
//!   `call.participant` `left` says it ended.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use ofscp_core::LocalId;
use ofscp_core::wire::{IceServer, SessionId, Signal, SignalPeer, Timestamp};
use ofscp_core::ws::{Body as _, CallSignalEvent, Event, ParticipantChange};
use tokio::runtime::Handle;

use super::fanout::{self, FanOut, FanOutHold, FanOutQueue};
use super::ice::IceProvider;
use super::limits::{ACTOR_BURST, ACTOR_RATE, ActorBuckets, RING_BURST, RING_INTERVAL};
use super::live::CallBook;
use super::notices::{RingNotices, StartedRing};
use super::ringing::RingGate;
use super::sfu::{Sfu, SfuListen};
use super::sfu_capacity::MeterStore;
use super::snapshots::Snapshots;
use super::{Audience, CallError, Effect};
use crate::groups::Groups;
use crate::signing::Clock;
use crate::ws::protocol::{self, ErrorEvent as _, WsError};
use crate::ws::{ConnId, Hub};

/// How long a client is told to wait after the ICE provider failed.
pub const ICE_RETRY_AFTER_SECS: u64 = 5;

/// The call layer of one provider that hosts calls.
pub struct CallHub {
    book: Arc<CallBook>,
    ice: IceProvider,
    pub(super) groups: Arc<Groups>,
    clock: Arc<dyn Clock>,
    ws: OnceLock<Weak<Hub>>,
    /// Each live participation's `iceServers`, by session.
    sessions: Mutex<HashMap<SessionId, Vec<IceServer>>>,
    /// The per-actor bucket for joins, updates and declines.
    pub(super) actor_limits: ActorBuckets,
    /// The per-caller ring bucket (§9.9).
    pub(super) ring_limits: ActorBuckets,
    /// Who may ring whom (`ringing.rs`), held weakly.
    pub(super) ring_gate: OnceLock<Weak<dyn RingGate>>,
    /// The ring, ring-ended and missed-call pushes and `missedCall`
    /// entries (`notices.rs`).
    notices: OnceLock<Arc<RingNotices>>,
    fanout: FanOutQueue,
    runtime: Handle,
    me: Weak<CallHub>,
    /// Bumped as each access change reaches the follower, before it
    /// snapshots the participants to re-check (`follow.rs`). A join that
    /// sees it move between its access read and its commit may have read
    /// access a change has since revoked, and asks for a re-check.
    access_epoch: AtomicU64,
    /// The channel events' step numbers and the snapshots that cover them
    /// (`snapshots.rs`). Locked only with the book's lock held. Lock
    /// order: the book, then this, then the registry (the worker holds it
    /// while it publishes); never the other way round.
    snapshots: Mutex<Snapshots>,
    /// The forwarding unit, when channel calls are hosted in `sfu`.
    sfu: Option<Sfu>,
    /// Where the forwarding unit's monthly egress meter is kept
    /// (`sfu_capacity.rs`).
    pub(super) meter: MeterStore,
}

impl std::fmt::Debug for CallHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallHub").finish_non_exhaustive()
    }
}

impl CallHub {
    /// A hub over `book`, minting `iceServers` from `ice`, reading access
    /// from `groups` and the time from `clock`, with the forwarding unit
    /// listening on `sfu` when there is one. Its tasks (the fan-out worker,
    /// the timers and the media loop) run on `runtime` and hold it only
    /// weakly.
    pub fn new(
        book: Arc<CallBook>,
        ice: IceProvider,
        groups: Arc<Groups>,
        clock: Arc<dyn Clock>,
        runtime: Handle,
        sfu: Option<SfuListen>,
        meter: MeterStore,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me: &Weak<Self>| {
            let (fanout, jobs) = FanOutQueue::new();
            runtime.spawn(fanout::run(me.clone(), jobs, fanout.holds()));
            let sfu = sfu.map(|listen| Sfu::start(listen, me.clone(), &runtime));
            Self {
                sfu,
                meter,
                book,
                ice,
                groups,
                clock,
                ws: OnceLock::new(),
                sessions: Mutex::new(HashMap::new()),
                actor_limits: ActorBuckets::new(ACTOR_BURST, ACTOR_RATE),
                ring_limits: ActorBuckets::every(RING_BURST, RING_INTERVAL),
                ring_gate: OnceLock::new(),
                notices: OnceLock::new(),
                fanout,
                runtime,
                me: me.clone(),
                access_epoch: AtomicU64::new(0),
                snapshots: Mutex::new(Snapshots::default()),
            }
        })
    }

    /// The access epoch, read before an access check.
    pub(super) fn access_epoch(&self) -> u64 {
        self.access_epoch.load(Ordering::SeqCst)
    }

    /// An access change arrived: move the epoch on.
    pub(super) fn bump_access_epoch(&self) {
        self.access_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Re-check `group`'s participants in the background.
    pub(super) fn recheck_later(&self, group: LocalId) {
        let Some(hub) = self.me.upgrade() else {
            return;
        };
        self.runtime
            .spawn(async move { hub.recheck_group(&group).await });
    }

    /// Deliver through `ws` from now on. Called once, where the state is
    /// built; the hub holds `ws` weakly (`ws` holds the hub).
    pub fn attach(&self, ws: &Arc<Hub>) {
        if self.ws.set(Arc::downgrade(ws)).is_err() {
            tracing::error!("the call hub was attached twice; the first attachment stands");
        }
    }

    /// Tell callees of rings through `notices` from now on (pushes and
    /// `missedCall` entries). Called once, where the state is built.
    pub fn attach_notices(&self, notices: Arc<RingNotices>) {
        if self.notices.set(notices).is_err() {
            tracing::error!("ring notices were attached twice; the first attachment stands");
        }
    }

    /// Wait until every `missedCall` entry owed so far has been made or
    /// given up on (tests, and graceful shutdown). The pushes they offer
    /// are Web Push's to flush.
    pub async fn flush_notices(&self) {
        if let Some(notices) = self.notices.get() {
            notices.flush().await;
        }
    }

    /// Hold the fan-out worker: no channel event reaches a non-participant
    /// subscriber until the returned hold is dropped, as when the worker
    /// lags behind a slow access read (`fanout.rs`). A test seam; nothing
    /// in the server takes one.
    pub fn hold_fanout(&self) -> FanOutHold {
        self.fanout.hold()
    }

    /// The live calls.
    pub fn book(&self) -> &Arc<CallBook> {
        &self.book
    }

    /// The WebSocket hub, while it lives.
    pub(super) fn ws(&self) -> Option<Arc<Hub>> {
        self.ws.get().and_then(Weak::upgrade)
    }

    /// Now, as the machine takes it.
    pub(super) fn now(&self) -> Timestamp {
        // A real clock is always within jiff's range; the epoch stands in
        // for a clock that is not, and only skews event times.
        Timestamp::from_second(self.unix_now()).unwrap_or(Timestamp::UNIX_EPOCH)
    }

    /// Now, in Unix seconds.
    pub(super) fn unix_now(&self) -> i64 {
        self.clock.now().unix_timestamp()
    }

    /// Mint the `iceServers` for `session` (§9.4).
    pub(super) async fn mint(
        &self,
        session: &SessionId,
    ) -> Result<Vec<IceServer>, super::ice::IceError> {
        self.ice.ice_servers(session, self.unix_now()).await
    }

    /// The `iceServers` kept for a live `session`.
    pub(super) fn servers_of(&self, session: &SessionId) -> Option<Vec<IceServer>> {
        self.sessions_lock().get(session).cloned()
    }

    /// Keep `servers` as `session`'s for as long as it lasts.
    pub(super) fn keep_servers(&self, session: SessionId, servers: Vec<IceServer>) {
        self.sessions_lock().insert(session, servers);
    }

    /// Revoke `servers`, minted for a participation that never began or has
    /// ended, in the background (§9.9). A failure is logged, without the
    /// credentials, and the credential simply lives out its ttl.
    pub(super) fn revoke(&self, servers: Vec<IceServer>) {
        let Some(hub) = self.me.upgrade() else {
            return;
        };
        self.runtime.spawn(async move {
            if let Err(e) = hub.ice.revoke(&servers).await {
                tracing::warn!(error = %e, "revoking a call session's TURN credentials failed");
            }
        });
    }

    /// The snapshot record. Take the book's lock first.
    pub(super) fn snapshots(&self) -> std::sync::MutexGuard<'_, Snapshots> {
        self.snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn sessions_lock(&self) -> std::sync::MutexGuard<'_, HashMap<SessionId, Vec<IceServer>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The connection `conn` closed: suspend its participation (§9.3,
    /// *Disconnects*).
    pub fn disconnect(&self, conn: ConnId) {
        let mut calls = self.book.lock();
        let effects = calls.disconnect(conn);
        self.apply(effects, &HashMap::new());
        self.snapshots().forget(conn);
        drop(calls);
    }

    /// Apply a step's `effects`, in order. Called with the book's lock
    /// still held, so nothing another step causes comes between them.
    /// `moved` holds the `iceServers` minted for a move's new session.
    pub(super) fn apply(&self, effects: Vec<Effect>, moved: &HashMap<SessionId, Vec<IceServer>>) {
        let ws = self.ws();
        for effect in effects {
            match effect {
                Effect::Emit { audience, event } => {
                    self.ended_session(&event);
                    if let Some(sfu) = &self.sfu {
                        sfu.observe(&event);
                    }
                    if let Some(ws) = &ws {
                        self.emit(ws, audience, &event);
                    }
                }
                Effect::ScheduleGrace {
                    call,
                    session,
                    generation,
                    after,
                } => self.after(after, move |hub| {
                    let now = hub.now();
                    let mut calls = hub.book.lock();
                    let effects = calls.grace_expired(&call, &session, generation, now);
                    hub.apply(effects, &HashMap::new());
                    drop(calls);
                }),
                Effect::ScheduleRing {
                    call,
                    generation,
                    after,
                } => self.after(after, move |hub| {
                    let now = hub.now();
                    let mut calls = hub.book.lock();
                    let effects = calls.ring_expired(&call, generation, now);
                    hub.apply(effects, &HashMap::new());
                    drop(calls);
                }),
                // Under the book's lock, after the step's events took their
                // step numbers (lock order: book, then snapshots).
                Effect::Covered { conn, channel_id } => {
                    self.snapshots().sent(conn, &channel_id);
                }
                Effect::Moved {
                    conn,
                    call,
                    session,
                } => {
                    let ice_servers = moved.get(&session).cloned().unwrap_or_default();
                    self.keep_servers(session.clone(), ice_servers.clone());
                    let event = Event::CallMoved(ofscp_core::wire::CallSession {
                        call: *call,
                        session,
                        ice_servers,
                    });
                    if let Some(ws) = &ws {
                        self.send(ws, conn, &event, None);
                    }
                }
                // Neither waits: the pushes are queued, and the entry is
                // made off this thread (`notices.rs`).
                Effect::RingStarted {
                    call,
                    dm_id,
                    caller,
                    callee,
                    video,
                    rings_for,
                } => {
                    if let Some(notices) = self.notices.get() {
                        let ring = StartedRing {
                            dm_id,
                            caller,
                            callee,
                            video,
                            rings_for,
                        };
                        notices.started(call, ring);
                    }
                }
                Effect::RingEnded { call, outcome, .. } => {
                    tracing::debug!(call = %call, ?outcome, "a ring ended");
                    if let Some(notices) = self.notices.get() {
                        notices.ended(call, outcome);
                    }
                }
            }
        }
    }

    /// When `event` says a participation ended, revoke its credentials.
    fn ended_session(&self, event: &Event) {
        if let Event::CallParticipant(p) = event
            && p.state == ParticipantChange::Left
            && let Some(servers) = self.sessions_lock().remove(&p.participant.session)
        {
            self.revoke(servers);
        }
    }

    /// Send `event` to `audience` (§9.8).
    fn emit(&self, ws: &Hub, audience: Audience, event: &Event) {
        let Some((kind, text)) = encode(event, None, ws.now()) else {
            return;
        };
        match audience {
            // Confirmed connections only, so the `call.ring` a connection
            // gets as it is confirmed is never sent twice (`ringing.rs`).
            Audience::Actors(actors) => {
                for actor in &actors {
                    ws.registry().send_to_confirmed(actor, &text);
                }
            }
            Audience::Channel {
                group_id,
                channel_id,
                participants,
            } => {
                for conn in &participants {
                    if let Some(shared) = ws.registry().shared(*conn) {
                        shared.deliver(text.clone());
                    }
                }
                let job = FanOut {
                    group_id,
                    channel_id,
                    call: event_call(event),
                    kind,
                    text,
                    skip: participants,
                    // Under the lock, with the step: a subscription made
                    // after this never receives the event (`fanout.rs`).
                    mark: ws.registry().mark(),
                    step: self.snapshots().step(),
                };
                // Never waits (this runs under the lock). An event the full
                // queue refuses closes the subscribers it would have reached,
                // so they reconnect and re-read (`fanout.rs`).
                self.fanout.offer(ws.registry(), job);
            }
        }
    }

    /// The forwarding unit, when there is one.
    pub(super) fn sfu(&self) -> Option<&Sfu> {
        self.sfu.as_ref()
    }

    /// Deliver the forwarding unit's `signal` to `session` of `call` as a
    /// `call.signal` with `from: "sfu"` (§9.4), under the call lock, so it
    /// follows every event already queued for that connection. `false` if
    /// the participation has ended or is suspended: it is dropped.
    pub(super) fn deliver_sfu_signal(
        &self,
        call: &LocalId,
        session: &SessionId,
        signal: Signal,
    ) -> bool {
        let calls = self.book.lock();
        let Some(conn) = calls.sfu_addressee(call, session) else {
            return false;
        };
        let Some(ws) = self.ws() else {
            return false;
        };
        let event = Event::CallSignal(CallSignalEvent {
            call: call.clone(),
            from: SignalPeer::Sfu,
            from_user: None,
            signal,
        });
        self.send(&ws, conn, &event, None);
        drop(calls);
        true
    }

    /// Send `event` to the one connection `conn`, with `correlation`.
    pub(super) fn send(&self, ws: &Hub, conn: ConnId, event: &Event, correlation: Option<&str>) {
        if let Some((_, text)) = encode(event, correlation, ws.now())
            && let Some(shared) = ws.registry().shared(conn)
        {
            shared.deliver(text);
        }
    }

    /// Send `error` to `conn`, answering the command `correlation`.
    pub(super) fn send_error(&self, conn: ConnId, correlation: &str, error: &WsError) {
        if let Some(ws) = self.ws()
            && let Some(shared) = ws.registry().shared(conn)
        {
            shared.deliver(error.to_event(Some(correlation), ws.now()).into());
        }
    }

    /// Run `then` with the hub after `after`, unless the hub is gone.
    fn after(&self, after: Duration, then: impl FnOnce(&CallHub) + Send + 'static) {
        let me = self.me.clone();
        self.runtime.spawn(async move {
            tokio::time::sleep(after).await;
            if let Some(hub) = me.upgrade() {
                then(&hub);
            }
        });
    }
}

/// The call a channel event is about, for the fan-out's skip list.
fn event_call(event: &Event) -> Option<LocalId> {
    match event {
        Event::CallStarted(e) => Some(e.call.id.clone()),
        Event::CallEnded(e) => Some(e.call_id.clone()),
        Event::CallParticipant(e) => Some(e.call_id.clone()),
        _ => None,
    }
}

/// `event` as a frame, with its type; `None` (logged) if it cannot be
/// encoded, which a well-formed event never is.
pub(super) fn encode(
    event: &Event,
    correlation: Option<&str>,
    now: i64,
) -> Option<(String, Arc<str>)> {
    match event.encode() {
        Ok((kind, data)) => {
            let text: Arc<str> = protocol::event(&kind, correlation, data, now).into();
            Some((kind, text))
        }
        Err(e) => {
            tracing::error!(error = %e, "a call event could not be encoded");
            None
        }
    }
}

/// The WebSocket error for a refused call step (§2.6, §7.3).
pub fn ws_error(e: CallError, message: &str) -> WsError {
    let error = WsError::new(e.code(), e.status(), message);
    match e {
        CallError::TooManyRequests { retry_after_secs }
        | CallError::ServiceUnavailable {
            retry_after_secs, ..
        } => error.with_retry_after(retry_after_secs),
        _ => error,
    }
}
