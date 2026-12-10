//! The forwarding unit's sans-IO core (0028, *SFU: str0m, in process*).
//!
//! It owns no socket, task or clock: the media loop (`io.rs`) feeds it
//! signals, datagrams, roster changes and the time, and sends what it
//! returns. That makes every path testable with controlled time.
//!
//! One [`Peer`] per participant session that has offered to `"sfu"`; a
//! new initial offer from the session replaces it, and so does an answer
//! from another peer connection of the client's, with an initial offer of
//! the host's (§9.3, *Initial offers*). The core follows a resume from the
//! roster ([`Member::resumes`]; §9.3, *Reconnecting*). Datagrams are
//! routed by [`Demux`], and a poll runs only the connections that got
//! input, were written to, or whose timer is due ([`Timers`]), so a
//! datagram costs one connection's work, not every connection's.
//!
//! Each receiver is forwarded one layer of each sender's video track,
//! chosen every [`CHOOSE_INTERVAL`] to fit the smaller of its media
//! budget and its measured bandwidth (`choose`; 0028, **Simulcast**),
//! and within its share of the provider-wide budget (*Provider-wide*).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{SessionId, Signal};
use str0m::Input;
use str0m::media::{KeyframeRequestKind, MediaData, Rid};
use str0m::net::{Protocol, Receive};

use super::capacity::Load;
use super::demux::{self, Demux};
use super::layers::MEDIA_BUDGET_BPS;
use super::peer::{ANSWER_TIMEOUT, Forwarded, Peer, PeerEvent, TrackKey};
use super::roster::Member;
use super::route;
use super::sched::Timers;

mod choose;
mod negotiate;

/// How often each receiver's layers are chosen again.
pub const CHOOSE_INTERVAL: Duration = Duration::from_millis(500);

/// Where a connection's bandwidth estimate starts, in bits per second of
/// payload (as str0m's estimate counts), before TWCC feedback moves it:
/// a receiver's layers are chosen within it until str0m gives its first
/// estimate, so a receiver starts on low layers and steps up as probing
/// finds room.
pub const INITIAL_ESTIMATE_BPS: u64 = 1_000_000;

/// What the core asks its shell to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfuOutput {
    /// Send `contents` to `destination` from the media socket.
    Transmit {
        /// Where to.
        destination: SocketAddr,
        /// The datagram.
        contents: Vec<u8>,
    },
    /// Deliver the host's `call.signal` (`from: "sfu"`) to `session` of
    /// `call`, if it is still a participant there and not suspended, and
    /// report back with [`SfuCore::undelivered`] and `ticket` if not.
    Signal {
        /// The call.
        call: LocalId,
        /// The addressee.
        session: SessionId,
        /// What it says.
        signal: Signal,
        /// Which signal of which connection this is.
        ticket: Ticket,
    },
}

/// Names one host signal, for [`SfuCore::undelivered`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    conn: u64,
    /// The offer's number on its connection; 0 for an answer or a
    /// candidate, whose loss leaves nothing to undo.
    offer: u64,
}

/// The forwarding unit.
#[derive(Debug)]
pub struct SfuCore {
    public: SocketAddr,
    members: HashMap<SessionId, Member>,
    seen: u64,
    peers: HashMap<SessionId, Peer>,
    /// The number of the next connection made.
    next_conn: u64,
    demux: Demux,
    timers: Timers,
    /// Connections with output to drain: they got input, were written
    /// to, or changed negotiation state.
    ready: HashSet<SessionId>,
    /// The forwarded sets may have changed: reconcile before the next
    /// negotiation.
    dirty: bool,
    answer_timeout: Duration,
    /// The most media forwarded to one receiver, in bits per second.
    media_budget: u64,
    /// Where each connection's bandwidth estimate starts.
    initial_estimate: u64,
    /// When the receivers' layers are next chosen.
    next_choice: Instant,
    /// The media shared among every receiver, in bits per second (0028,
    /// *Provider-wide*).
    egress_budget: u64,
    /// The load measured at the last choice, until taken.
    load: Option<Load>,
}

impl SfuCore {
    /// A core whose host candidate is `public`: the address clients reach
    /// the media socket at.
    pub fn new(public: SocketAddr) -> Self {
        Self {
            public,
            members: HashMap::new(),
            seen: 0,
            peers: HashMap::new(),
            next_conn: 1,
            demux: Demux::default(),
            timers: Timers::default(),
            ready: HashSet::new(),
            dirty: false,
            answer_timeout: ANSWER_TIMEOUT,
            media_budget: MEDIA_BUDGET_BPS,
            initial_estimate: INITIAL_ESTIMATE_BPS,
            next_choice: Instant::now(),
            egress_budget: u64::MAX,
            load: None,
        }
    }

    /// Keep each receiver's media under `bps` bits per second on the
    /// wire, instead of
    /// [`MEDIA_BUDGET_BPS`] (tests).
    #[must_use]
    pub fn with_media_budget(mut self, bps: u64) -> Self {
        self.media_budget = bps;
        self
    }

    /// Start each connection's bandwidth estimate at `bps` bits per
    /// second, instead of [`INITIAL_ESTIMATE_BPS`] (tests).
    #[must_use]
    pub fn with_initial_estimate(mut self, bps: u64) -> Self {
        self.initial_estimate = bps;
        self
    }

    /// Roll a host offer back after `timeout` unanswered, instead of
    /// [`ANSWER_TIMEOUT`] (tests).
    #[must_use]
    pub fn with_answer_timeout(mut self, timeout: Duration) -> Self {
        self.answer_timeout = timeout;
        self
    }

    /// The version of the roster last synced.
    pub fn roster_version(&self) -> u64 {
        self.seen
    }

    /// Take the roster at `version`: release every session no longer in it
    /// (its participation ended), follow the others' flags, and follow
    /// each one that resumed since (§9.3, *Reconnecting*): its negotiation
    /// in progress is abandoned, or its connection closed if it has no
    /// remote description, and nothing is offered to it until its next
    /// offer is answered.
    pub fn sync(&mut self, version: u64, members: HashMap<SessionId, Member>) {
        self.seen = version;
        let gone: Vec<SessionId> = self
            .peers
            .keys()
            .filter(|s| !members.contains_key(*s))
            .cloned()
            .collect();
        for session in gone {
            self.release(&session);
        }
        let mut closed = Vec::new();
        for (session, peer) in &mut self.peers {
            let Some(member) = members.get(session) else {
                continue;
            };
            if member.flags != peer.flags {
                peer.flags = member.flags;
                self.dirty = true;
            }
            if member.resumes != peer.resumes {
                peer.resumes = member.resumes;
                if peer.follow_resume() {
                    self.ready.insert(session.clone());
                } else {
                    closed.push(session.clone());
                }
            }
        }
        for session in closed {
            self.release(&session);
        }
        self.members = members;
    }

    /// The sessions with a live connection to the host.
    pub fn peers(&self) -> impl Iterator<Item = &SessionId> {
        self.peers.keys()
    }

    /// A datagram from `source` on the media socket. One that names no
    /// connection costs two lookups and is dropped.
    pub fn receive(&mut self, source: SocketAddr, contents: &[u8], now: Instant) {
        let Some(session) = self.demux.route(source, contents).cloned() else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&session) else {
            return;
        };
        // The connection sees the address it advertised, not the
        // loopback one the platform forwards to (0028, *Infrastructure*).
        let Ok(receive) = Receive::new(Protocol::Udp, source, self.public, contents) else {
            return;
        };
        let input = Input::Receive(now, receive);
        if !peer.accepts(&input) {
            return;
        }
        peer.input(input);
        if demux::is_stun(contents) {
            self.demux.learn(source, &session);
        }
        self.ready.insert(session);
    }

    /// Run the connections that are due or have work up to `now`, forward
    /// what they received, and renegotiate where the forwarded sets
    /// changed.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<SfuOutput>) {
        for session in self.timers.due(now) {
            if let Some(peer) = self.peers.get_mut(&session) {
                peer.tick(now);
                self.ready.insert(session);
            }
        }
        if now >= self.next_choice && !self.peers.is_empty() {
            self.next_choice = now + CHOOSE_INTERVAL;
            self.choose(now);
        }
        // Forwarding writes into other connections, which then have more
        // to send: run until everything is drained.
        let mut touched = HashSet::new();
        while !self.ready.is_empty() {
            let mut produced = Vec::new();
            for session in std::mem::take(&mut self.ready) {
                if let Some(peer) = self.peers.get_mut(&session) {
                    let mut events = Vec::new();
                    peer.drain(&mut events);
                    produced.extend(events.into_iter().map(|e| (session.clone(), e)));
                    touched.insert(session);
                }
            }
            for (session, event) in produced {
                match event {
                    PeerEvent::Transmit(destination, contents) => out.push(SfuOutput::Transmit {
                        destination,
                        contents,
                    }),
                    PeerEvent::Media(data) => self.forward(&session, &data, now),
                    PeerEvent::Keyframe(mid, kind) => {
                        let key = self
                            .peers
                            .get_mut(&session)
                            .and_then(|p| p.keyframe_wanted(mid, now));
                        if let Some((key, rid)) = key {
                            self.keyframe(&key, rid, kind, now, true);
                        }
                    }
                }
            }
        }
        let dead: Vec<SessionId> = touched
            .iter()
            .filter(|s| self.peers.get(*s).is_some_and(|p| !p.is_alive()))
            .cloned()
            .collect();
        for session in &dead {
            self.release(session);
        }
        self.renegotiate(&touched, now, out);
        for session in &touched {
            if let Some(at) = self.peers.get(session).and_then(Peer::deadline) {
                self.timers.schedule(session, at);
            }
        }
    }

    /// When [`Self::poll`] should next run, if nothing arrives first.
    pub fn deadline(&mut self) -> Option<Instant> {
        if !self.ready.is_empty() {
            return Some(Instant::now());
        }
        let timer = self.timers.next();
        if self.peers.is_empty() {
            return timer;
        }
        Some(timer.map_or(self.next_choice, |t| t.min(self.next_choice)))
    }

    /// Drop `session`'s connection, if any: what it sent is forwarded no
    /// more, and the others are re-offered without it. When it was the
    /// last, the load is measured empty: with no connection there is no
    /// choice to measure it, and the last one's receivers are gone.
    fn release(&mut self, session: &SessionId) {
        if self.peers.remove(session).is_some() {
            self.dirty = true;
            if self.peers.is_empty() {
                self.load = Some(Load::default());
            }
        }
        self.demux.forget(session);
        self.timers.forget(session);
        self.ready.remove(session);
    }

    /// Forward `data`, received from `from`, to everyone in its call that
    /// §9.5 lets have it: its audio, and its video to each receiver the
    /// layer chosen for it carries.
    fn forward(&mut self, from: &SessionId, data: &MediaData, now: Instant) {
        let Some(sender) = self.peers.get_mut(from) else {
            return;
        };
        if !sender.received(data, now) {
            return;
        }
        let Some(track) = sender.tracks_in.get(&data.mid) else {
            return;
        };
        let source = track.source;
        let (call, flags) = (sender.call.clone(), sender.flags);
        let key = TrackKey {
            session: from.clone(),
            conn: sender.conn,
            mid: data.mid,
        };
        let targets: Vec<SessionId> = self
            .peers
            .iter()
            .filter(|(s, p)| *s != from && p.call == call)
            .filter(|(_, p)| route::forwards(source, flags, p.flags))
            .map(|(s, _)| s.clone())
            .collect();
        for session in targets {
            let Some(peer) = self.peers.get_mut(&session) else {
                continue;
            };
            match peer.forward(&key, data) {
                Forwarded::Written => {
                    self.ready.insert(session);
                }
                Forwarded::Unchosen => self.next_choice = now,
                Forwarded::Dropped => {}
            }
        }
        if !data.contiguous {
            self.keyframe(&key, data.rid, KeyframeRequestKind::Fir, now, false);
        }
    }

    /// Ask the sender of `key` for a keyframe on its layer `rid`.
    fn keyframe(
        &mut self,
        key: &TrackKey,
        rid: Option<Rid>,
        kind: KeyframeRequestKind,
        now: Instant,
        force: bool,
    ) {
        if let Some(peer) = self.peers.get_mut(&key.session)
            && peer.conn == key.conn
        {
            peer.request_keyframe(key.mid, rid, kind, now, force);
            self.ready.insert(key.session.clone());
        }
    }
}
