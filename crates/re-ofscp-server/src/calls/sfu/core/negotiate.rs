//! The core's negotiation (§9.3 *Initial offers*, §9.4): the client's
//! signals, the connections they make or replace, and the host's offers
//! that bring each connection's forwarded sections in line with its call.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use ofscp_core::LocalId;
use ofscp_core::wire::{IceCandidate, SessionId, Signal, TrackLabel, TrackSource};

use super::{SfuCore, SfuOutput, Ticket};
use crate::calls::sfu::peer::{AnswerOutcome, OfferKind, Peer, TrackKey};
use crate::calls::sfu::roster::Member;
use crate::calls::sfu::{route, sdp};

impl SfuCore {
    /// A `call.signal` from `session` of `call` to `"sfu"`, already
    /// routed by the machine, which took it when `session` had resumed
    /// `resumes` times. One from a session the roster no longer holds is
    /// dropped: its participation ended after it was sent. So is one taken
    /// before a resume the core has followed: it was sent on the
    /// rejoiner's old connection, which the rejoiner disregards (§9.3).
    pub fn signal(
        &mut self,
        call: &LocalId,
        session: &SessionId,
        resumes: u64,
        signal: Signal,
        now: Instant,
        out: &mut Vec<SfuOutput>,
    ) {
        let Some(member) = self.members.get(session).filter(|m| &m.call == call) else {
            return;
        };
        if resumes < member.resumes {
            return;
        }
        let member = member.clone();
        match signal {
            Signal::Offer { sdp, tracks } => self.offer(&member, session, &sdp, &tracks, now, out),
            Signal::Answer { sdp, tracks } => {
                let Some(peer) = self.peers.get_mut(session) else {
                    return;
                };
                match peer.accept_answer(&sdp, &tracks, now) {
                    AnswerOutcome::Applied(opened) => {
                        // A section just opened gets its layer, and a
                        // keyframe asked for it, at once.
                        if !opened.is_empty() {
                            self.next_choice = now;
                        }
                        self.dirty = true;
                    }
                    AnswerOutcome::Stale => {}
                    AnswerOutcome::Replace => self.replace(&member, session, now, out),
                }
                self.ready.insert(session.clone());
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

    /// The client's offer (§9.3, *Initial offers*): an initial one is
    /// answered on a new connection, which replaces the one held, unless
    /// it crosses the host's own initial offer (the host is impolite and
    /// ignores it); a renegotiation is answered on the connection held,
    /// unless it collides with the host's offer in flight.
    fn offer(
        &mut self,
        member: &Member,
        session: &SessionId,
        sdp: &str,
        tracks: &[TrackLabel],
        now: Instant,
        out: &mut Vec<SfuOutput>,
    ) {
        // The hub refuses these with `bad_request`; this guards the
        // core's other callers.
        let offer = match sdp::check_offer(sdp) {
            Ok(offer) => offer,
            Err(e) => {
                tracing::debug!(error = %e, "an sfu client's offer was refused");
                return;
            }
        };
        let kind = self.peers.get_mut(session).map_or(OfferKind::Initial, |p| {
            p.offer_kind(sdp::session_of(&offer), now)
        });
        match kind {
            OfferKind::Crossing => return,
            OfferKind::Initial => {
                self.release(session);
                if !self.connect(member, session, now) {
                    return;
                }
            }
            OfferKind::Renegotiation => {}
        }
        let Some(peer) = self.peers.get_mut(session) else {
            return;
        };
        let Some(answer) = peer.accept_offer(offer, tracks, now) else {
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
            call: member.call.clone(),
            session: session.clone(),
            signal: answer,
            ticket,
        });
        if kind == OfferKind::Initial {
            // The host's one candidate is in its answer; there are no
            // more (§9.4: an empty candidate ends them).
            out.push(end_of_candidates(&member.call, session, ticket));
        }
        self.ready.insert(session.clone());
        self.dirty = true;
    }

    /// Close `session`'s connection, which its client's answer cannot
    /// continue, and send an initial offer from a new one (§9.3, *Initial
    /// offers*: "in `sfu`, the host too"; §9.4 *SFU*), carrying what the
    /// client is forwarded.
    fn replace(
        &mut self,
        member: &Member,
        session: &SessionId,
        now: Instant,
        out: &mut Vec<SfuOutput>,
    ) {
        self.release(session);
        if !self.connect(member, session, now) {
            return;
        }
        let wanted = self.wanted_by(session);
        let Some(peer) = self.peers.get_mut(session) else {
            return;
        };
        peer.reconcile(&wanted);
        let Some((offer, seq)) = peer.initial_offer(now) else {
            return;
        };
        let conn = peer.conn;
        let deadline = peer.deadline();
        if let Some(ufrag) = peer.ufrag() {
            self.demux.set_ufrag(session, ufrag.to_owned());
        }
        out.push(SfuOutput::Signal {
            call: member.call.clone(),
            session: session.clone(),
            signal: offer,
            ticket: Ticket { conn, offer: seq },
        });
        out.push(end_of_candidates(
            &member.call,
            session,
            Ticket { conn, offer: 0 },
        ));
        if let Some(at) = deadline {
            self.timers.schedule(session, at);
        }
    }

    /// Make a new connection for `session`, a `member` of the roster.
    /// `false` if str0m could not make one.
    fn connect(&mut self, member: &Member, session: &SessionId, now: Instant) -> bool {
        let conn = self.next_conn;
        match Peer::new(
            conn,
            member.call.clone(),
            member.flags,
            self.public,
            self.answer_timeout,
            self.initial_estimate,
            now,
        ) {
            Ok(mut peer) => {
                peer.resumes = member.resumes;
                self.next_conn += 1;
                self.peers.insert(session.clone(), peer);
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "an sfu peer connection could not be made");
                false
            }
        }
    }

    /// Bring the connections' forwarded sections in line with who is in
    /// their call and what they may send, and offer where that changed:
    /// every connection when anything changed, otherwise those in
    /// `touched` (an answer timeout or a rollback only touches its own).
    pub(super) fn renegotiate(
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

/// The end of the host's candidates (§9.4: an empty candidate ends them):
/// its one candidate is in its description.
fn end_of_candidates(call: &LocalId, session: &SessionId, ticket: Ticket) -> SfuOutput {
    SfuOutput::Signal {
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
        ticket,
    }
}
