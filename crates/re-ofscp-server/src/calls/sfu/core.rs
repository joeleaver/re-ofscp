//! The forwarding unit's sans-IO core (0028, *SFU: str0m, in process*).
//!
//! It owns no socket, task or clock: the media loop (`io.rs`) feeds it
//! signals, datagrams, roster changes and the time, and sends what it
//! returns. That makes every path testable with controlled time.
//!
//! One [`Peer`] per participant session that has offered to `"sfu"`; a
//! new initial offer from the session replaces it (§9.3). Datagrams are
//! routed by [`Demux`], and a poll runs only the connections that got
//! input, were written to, or whose timer is due ([`Timers`]), so a
//! datagram costs one connection's work, not every connection's.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{IceCandidate, SessionId, Signal};
use str0m::Input;
use str0m::media::{KeyframeRequestKind, MediaData};
use str0m::net::{Protocol, Receive};

use super::demux::{self, Demux};
use super::peer::{ANSWER_TIMEOUT, Peer, PeerEvent, TrackKey};
use super::roster::Member;
use super::sched::Timers;
use super::{route, sdp};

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
        }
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
    /// (its participation ended), and follow the others' flags.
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
        for (session, peer) in &mut self.peers {
            if let Some(member) = members.get(session)
                && member.flags != peer.flags
            {
                peer.flags = member.flags;
                self.dirty = true;
            }
        }
        self.members = members;
    }

    /// The sessions with a live connection to the host.
    pub fn peers(&self) -> impl Iterator<Item = &SessionId> {
        self.peers.keys()
    }

    /// A `call.signal` from `session` of `call` to `"sfu"`, already
    /// routed by the machine. One from a session the roster no longer
    /// holds is dropped: its participation ended after it was sent.
    pub fn signal(
        &mut self,
        call: &LocalId,
        session: &SessionId,
        signal: Signal,
        now: Instant,
        out: &mut Vec<SfuOutput>,
    ) {
        let Some(member) = self.members.get(session).filter(|m| &m.call == call) else {
            return;
        };
        let (call, flags) = (member.call.clone(), member.flags);
        match signal {
            Signal::Offer { sdp, tracks } => {
                // The hub refuses these with `bad_request`; this guards
                // the core's other callers.
                let offer = match sdp::check_offer(&sdp) {
                    Ok(offer) => offer,
                    Err(e) => {
                        tracing::debug!(error = %e, "an sfu client's offer was refused");
                        return;
                    }
                };
                // A new peer connection's offer, or one to a connection
                // that ended, gets a new connection (§9.3: "a peer that
                // receives an initial offer from a session with which it
                // still holds a peer connection MUST replace that
                // connection with a new one").
                let fresh = self.peers.get(session).is_none_or(|p| {
                    !p.is_alive()
                        || p.remote_session()
                            .is_some_and(|r| r != sdp::session_of(&offer))
                });
                if fresh {
                    self.release(session);
                    let conn = self.next_conn;
                    match Peer::new(
                        conn,
                        call.clone(),
                        flags,
                        self.public,
                        self.answer_timeout,
                        now,
                    ) {
                        Ok(peer) => {
                            self.next_conn += 1;
                            self.peers.insert(session.clone(), peer);
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "an sfu peer connection could not be made");
                            return;
                        }
                    }
                }
                let Some(peer) = self.peers.get_mut(session) else {
                    return;
                };
                let Some(answer) = peer.accept_offer(offer, &tracks, now) else {
                    return;
                };
                let ticket = Ticket {
                    conn: peer.conn,
                    offer: 0,
                };
                if let Some(ufrag) = peer.ufrag() {
                    self.demux.set_ufrag(session, ufrag.to_owned());
                }
                out.push(SfuOutput::Signal {
                    call: call.clone(),
                    session: session.clone(),
                    signal: answer,
                    ticket,
                });
                if fresh {
                    // The host's one candidate is in its answer; there
                    // are no more (§9.4: an empty candidate ends them).
                    out.push(SfuOutput::Signal {
                        call,
                        session: session.clone(),
                        signal: Signal::Ice {
                            candidate: IceCandidate {
                                candidate: String::new(),
                                sdp_mid: None,
                                sdp_m_line_index: None,
                                username_fragment: None,
                            },
                        },
                        ticket,
                    });
                }
                self.ready.insert(session.clone());
                self.dirty = true;
            }
            Signal::Answer { sdp, tracks } => {
                let Some(peer) = self.peers.get_mut(session) else {
                    return;
                };
                let opened = peer.accept_answer(&sdp, &tracks);
                for key in opened {
                    self.keyframe(&key, KeyframeRequestKind::Pli, now, true);
                }
                self.ready.insert(session.clone());
                self.dirty = true;
            }
            Signal::Ice { candidate } => {
                if let Some(peer) = self.peers.get_mut(session) {
                    peer.add_candidate(&candidate);
                    self.ready.insert(session.clone());
                }
            }
        }
    }

    /// The host's signal `ticket` to `session` could not be delivered
    /// (§9.4: a suspended participant gets none).
    pub fn undelivered(&mut self, session: &SessionId, ticket: Ticket) {
        if let Some(peer) = self.peers.get_mut(session)
            && peer.conn == ticket.conn
            && ticket.offer != 0
        {
            peer.undelivered(ticket.offer);
            self.ready.insert(session.clone());
        }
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
                        if let Some(key) = key {
                            self.keyframe(&key, kind, now, true);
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
        if self.ready.is_empty() {
            self.timers.next()
        } else {
            Some(Instant::now())
        }
    }

    /// Drop `session`'s connection, if any: what it sent is forwarded no
    /// more, and the others are re-offered without it.
    fn release(&mut self, session: &SessionId) {
        if self.peers.remove(session).is_some() {
            self.dirty = true;
        }
        self.demux.forget(session);
        self.timers.forget(session);
        self.ready.remove(session);
    }

    /// Forward `data`, received from `from`, to everyone in its call that
    /// §9.5 lets have it.
    fn forward(&mut self, from: &SessionId, data: &MediaData, now: Instant) {
        let Some(sender) = self.peers.get(from) else {
            return;
        };
        let Some(track) = sender.tracks_in.get(&data.mid) else {
            return;
        };
        // Simulcast layers are chosen in a later stage; until `sfu`
        // advertises `simulcast` (§9.1) a client sends none (§9.4).
        if data.rid.is_some() {
            return;
        }
        let source = track.source;
        let (call, flags) = (sender.call.clone(), sender.flags);
        let key = TrackKey {
            session: from.clone(),
            conn: sender.conn,
            mid: data.mid,
        };
        let targets: Vec<(SessionId, str0m::media::Mid)> = self
            .peers
            .iter()
            .filter(|(s, p)| *s != from && p.call == call)
            .filter(|(_, p)| route::forwards(source, flags, p.flags))
            .filter_map(|(s, p)| p.open_mid(&key).map(|m| (s.clone(), m)))
            .collect();
        for (session, mid) in targets {
            if let Some(peer) = self.peers.get_mut(&session) {
                peer.write(mid, data);
                self.ready.insert(session);
            }
        }
        if !data.contiguous {
            self.keyframe(&key, KeyframeRequestKind::Fir, now, false);
        }
    }

    /// Ask the sender of `key` for a keyframe.
    fn keyframe(&mut self, key: &TrackKey, kind: KeyframeRequestKind, now: Instant, force: bool) {
        if let Some(peer) = self.peers.get_mut(&key.session)
            && peer.conn == key.conn
        {
            peer.request_keyframe(key.mid, kind, now, force);
            self.ready.insert(key.session.clone());
        }
    }

    /// Bring the connections' forwarded sections in line with who is in
    /// their call and what they may send, and offer where that changed:
    /// every connection when anything changed, otherwise those in
    /// `touched` (an answer timeout or a rollback only touches its own).
    fn renegotiate(
        &mut self,
        touched: &HashSet<SessionId>,
        now: Instant,
        out: &mut Vec<SfuOutput>,
    ) {
        let all = std::mem::take(&mut self.dirty);
        if all {
            let wanted: HashMap<SessionId, HashMap<TrackKey, _>> = self
                .peers
                .keys()
                .map(|receiver| (receiver.clone(), self.wanted_by(receiver)))
                .collect();
            for (receiver, wanted) in wanted {
                if let Some(peer) = self.peers.get_mut(&receiver) {
                    peer.reconcile(&wanted);
                }
            }
        }
        let mut offered = Vec::new();
        for (session, peer) in &mut self.peers {
            if !all && !touched.contains(session) {
                continue;
            }
            if let Some((offer, seq)) = peer.negotiate(now) {
                out.push(SfuOutput::Signal {
                    call: peer.call.clone(),
                    session: session.clone(),
                    signal: offer,
                    ticket: Ticket {
                        conn: peer.conn,
                        offer: seq,
                    },
                });
                offered.push((session.clone(), peer.deadline()));
            }
        }
        for (session, at) in offered {
            if let Some(at) = at {
                self.timers.schedule(&session, at);
            }
        }
    }

    /// The tracks `receiver` should be forwarded: every visible track of
    /// every other connection in its call (§9.4, §9.5), at most one per
    /// source each (`Peer::relabel`).
    fn wanted_by(&self, receiver: &SessionId) -> HashMap<TrackKey, ofscp_core::wire::TrackSource> {
        let Some(call) = self.peers.get(receiver).map(|p| &p.call) else {
            return HashMap::new();
        };
        self.peers
            .iter()
            .filter(|(s, p)| *s != receiver && &p.call == call)
            .flat_map(|(s, p)| {
                p.tracks_in
                    .iter()
                    .filter(|(_, t)| route::visible(t.source, p.flags))
                    .map(move |(mid, t)| {
                        (
                            TrackKey {
                                session: s.clone(),
                                conn: p.conn,
                                mid: *mid,
                            },
                            t.source,
                        )
                    })
            })
            .collect()
    }
}
