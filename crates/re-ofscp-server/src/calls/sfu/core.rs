//! The forwarding unit's sans-IO core (0028, *SFU: str0m, in process*).
//!
//! It owns no socket, task or clock: the media loop (`io.rs`) feeds it
//! signals, datagrams, roster changes and the time, and sends what it
//! returns. That makes every path testable with controlled time.
//!
//! One [`Peer`] per participant session that has offered to `"sfu"`.
//! Datagrams are demultiplexed with `Rtc::accepts`, which keys a
//! connection by its ICE credentials and the address that proved them,
//! never by a source address alone (behind jkbase's SNAT every client
//! shares one, 0028 *Infrastructure*).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{IceCandidate, SessionId, Signal, TrackSource};
use str0m::Input;
use str0m::media::{KeyframeRequestKind, MediaData};
use str0m::net::{Protocol, Receive};

use super::peer::{ANSWER_TIMEOUT, Peer, PeerEvent, TrackKey};
use super::roster::Member;
use super::route;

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
    /// report back with [`SfuCore::undelivered`] if not.
    Signal {
        /// The call.
        call: LocalId,
        /// The addressee.
        session: SessionId,
        /// What it says.
        signal: Signal,
    },
}

/// The forwarding unit.
#[derive(Debug)]
pub struct SfuCore {
    public: SocketAddr,
    members: HashMap<SessionId, Member>,
    seen: u64,
    peers: HashMap<SessionId, Peer>,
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
        let before = self.peers.len();
        self.peers
            .retain(|session, _| members.contains_key(session));
        if self.peers.len() != before {
            self.dirty = true;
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
        match signal {
            Signal::Offer { sdp, tracks } => {
                let fresh = !self.peers.get(session).is_some_and(Peer::is_alive);
                if fresh {
                    let call = member.call.clone();
                    match Peer::new(call, member.flags, self.public, self.answer_timeout, now) {
                        Ok(peer) => {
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
                let Some(answer) = peer.accept_offer(&sdp, &tracks, now) else {
                    return;
                };
                out.push(SfuOutput::Signal {
                    call: call.clone(),
                    session: session.clone(),
                    signal: answer,
                });
                if fresh {
                    // The host's one candidate is in its answer; there
                    // are no more (§9.4: an empty candidate ends them).
                    out.push(SfuOutput::Signal {
                        call: call.clone(),
                        session: session.clone(),
                        signal: Signal::Ice {
                            candidate: IceCandidate {
                                candidate: String::new(),
                                sdp_mid: None,
                                sdp_m_line_index: None,
                                username_fragment: None,
                            },
                        },
                    });
                }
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
                self.dirty = true;
            }
            Signal::Ice { candidate } => {
                if let Some(peer) = self.peers.get_mut(session) {
                    peer.add_candidate(&candidate);
                }
            }
        }
    }

    /// The host's signal to `session` could not be delivered (§9.4: a
    /// suspended participant gets none).
    pub fn undelivered(&mut self, session: &SessionId) {
        if let Some(peer) = self.peers.get_mut(session) {
            peer.undelivered();
        }
    }

    /// A datagram from `source` on the media socket.
    pub fn receive(&mut self, source: SocketAddr, contents: &[u8], now: Instant) {
        // The connection sees the address it advertised, not the
        // loopback one the platform forwards to (0028, *Infrastructure*).
        let Ok(receive) = Receive::new(Protocol::Udp, source, self.public, contents) else {
            return;
        };
        let input = Input::Receive(now, receive);
        if let Some(peer) = self.peers.values_mut().find(|p| p.accepts(&input)) {
            peer.input(input);
        }
    }

    /// Run the connections up to `now`, forward what they received, and
    /// renegotiate where the forwarded sets changed.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<SfuOutput>) {
        for peer in self.peers.values_mut() {
            peer.tick(now);
        }
        // Forwarding writes into other connections, which then have more
        // to send: run until everything is drained.
        loop {
            let mut produced = Vec::new();
            for (session, peer) in &mut self.peers {
                let mut events = Vec::new();
                peer.drain(&mut events);
                produced.extend(events.into_iter().map(|e| (session.clone(), e)));
            }
            if produced.is_empty() {
                break;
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
                            .get(&session)
                            .and_then(|p| p.source_of(mid))
                            .cloned();
                        if let Some(key) = key {
                            self.keyframe(&key, kind, now, true);
                        }
                    }
                }
            }
        }
        let before = self.peers.len();
        self.peers.retain(|_, p| p.is_alive());
        if self.peers.len() != before {
            self.dirty = true;
        }
        self.renegotiate(now, out);
    }

    /// When [`Self::poll`] should next run, if nothing arrives first.
    pub fn deadline(&self) -> Option<Instant> {
        self.peers.values().filter_map(Peer::deadline).min()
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
            }
        }
        if !data.contiguous {
            self.keyframe(&key, KeyframeRequestKind::Fir, now, false);
        }
    }

    /// Ask the sender of `key` for a keyframe.
    fn keyframe(&mut self, key: &TrackKey, kind: KeyframeRequestKind, now: Instant, force: bool) {
        if let Some(peer) = self.peers.get_mut(&key.session) {
            peer.request_keyframe(key.mid, kind, now, force);
        }
    }

    /// Bring every connection's forwarded sections in line with who is in
    /// its call and what they may send, and offer where that changed.
    fn renegotiate(&mut self, now: Instant, out: &mut Vec<SfuOutput>) {
        if std::mem::take(&mut self.dirty) {
            let wanted: HashMap<SessionId, HashMap<TrackKey, TrackSource>> = self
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
        for (session, peer) in &mut self.peers {
            if let Some(offer) = peer.negotiate(now) {
                out.push(SfuOutput::Signal {
                    call: peer.call.clone(),
                    session: session.clone(),
                    signal: offer,
                });
            }
        }
    }

    /// The tracks `receiver` should be forwarded: every visible track of
    /// every other connection in its call (§9.4, §9.5).
    fn wanted_by(&self, receiver: &SessionId) -> HashMap<TrackKey, TrackSource> {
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
                                mid: *mid,
                            },
                            t.source,
                        )
                    })
            })
            .collect()
    }
}
