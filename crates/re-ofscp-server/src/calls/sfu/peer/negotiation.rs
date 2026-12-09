//! How a [`Peer`] negotiates with its client (§9.3 *Reconnecting* and
//! *Initial offers*, §9.4 *SFU* and *Renegotiation*; 0028,
//! *Negotiation*).
//!
//! * **Who offers.** The client makes the initial offer; the host answers.
//!   After that the host offers whenever the set of forwarded sections
//!   changes. The host makes an initial offer of its own only from a new
//!   connection that replaces one ([`Peer::initial_offer`]).
//! * **Collisions.** The host is *impolite*: a client offer that collides
//!   with one of the host's in flight is ignored, with the candidates that
//!   follow it, and the polite client rolls its own back and answers the
//!   host's. That includes two initial offers that cross
//!   ([`OfferKind::Crossing`]).
//! * **Answers.** An answer from another peer connection than the remote
//!   description's makes the core replace the connection
//!   ([`AnswerOutcome::Replace`]); any other answer the connection does not
//!   expect, or would refuse, is stale and changes nothing.
//! * **Stalls.** Two things would leave the host waiting forever for an
//!   answer, and both roll its offer back: the offer could not be
//!   delivered (the client is suspended, §9.3), or no answer came within
//!   the answer timeout ([`ANSWER_TIMEOUT`] by default). Either way the
//!   peer then *stalls*: the host offers again only after it has answered
//!   the client's next offer, so a client that cannot answer is not sent
//!   offer after offer.
//! * **Resumes.** The host follows a rejoiner ([`Peer::follow_resume`]):
//!   it abandons its negotiation in progress and offers nothing until it
//!   has answered the rejoiner's offer.
//! * **Sections it does not send on.** The host answers send only on a
//!   section it forwards a track on ([`Peer::withhold_unforwarded`]).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use ofscp_core::wire::{Signal, TrackLabel, TrackSource};
use str0m::change::{SdpAnswer, SdpApi, SdpOffer, SdpPendingOffer};
use str0m::media::{Direction, MediaKind, Mid};

use super::forward::Pick;
use super::{Peer, TrackKey};
use crate::calls::sfu::{route, sdp};

/// How long the host waits for the answer to its offer.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// A section the host forwards to the client.
#[derive(Debug)]
pub(super) struct OutTrack {
    pub(super) from: TrackKey,
    pub(super) source: TrackSource,
    pub(super) state: OutState,
    /// When a keyframe was last asked for it: a request of the client's
    /// passed on, or a layer switch.
    pub(super) last_keyframe_request: Option<Instant>,
    /// Which layer of its sender's track it carries.
    pub(super) pick: Pick,
}

/// The host's offer in flight.
#[derive(Debug)]
pub(super) struct Pending {
    pending: SdpPendingOffer,
    /// The offer as sent, which its answer must fit.
    offer: SdpOffer,
    since: Instant,
    /// Its number on this connection (see [`Peer::undelivered`]).
    seq: u64,
}

impl Pending {
    /// When its answer is overdue, after `timeout`.
    pub(super) fn due(&self, timeout: Duration) -> Instant {
        self.since + timeout
    }
}

/// Where a forwarded section is in its negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutState {
    /// Wanted; not offered yet.
    ToOpen,
    /// Offered, at this `mid`; not answered yet.
    Negotiating(Mid),
    /// Negotiated: media flows.
    Open(Mid),
    /// No longer wanted; its stop not offered yet.
    ToStop(Mid),
    /// Its stop offered; not answered yet.
    NegotiatingStop(Mid),
}

impl OutState {
    /// The `mid` the host sends on, if any: every section with one,
    /// except one whose stop is on offer.
    pub(super) fn sending_mid(self) -> Option<Mid> {
        match self {
            Self::Negotiating(m) | Self::Open(m) | Self::ToStop(m) => Some(m),
            Self::ToOpen | Self::NegotiatingStop(_) => None,
        }
    }
}

/// What a client's offer is to the connection (§9.3, *Initial offers*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferKind {
    /// From a new peer connection (or to a connection that ended): answer
    /// it on a new connection, which replaces this one.
    Initial,
    /// An initial offer crossing the host's own initial offer, still
    /// unanswered on a connection with no remote description: the host is
    /// impolite and ignores it, with the candidates that follow it.
    Crossing,
    /// From the client's current peer connection.
    Renegotiation,
}

/// What became of a client's answer.
#[derive(Debug, PartialEq, Eq)]
pub enum AnswerOutcome {
    /// Applied; the forwarded video sections it opened, whose senders
    /// should send a keyframe.
    Applied(Vec<TrackKey>),
    /// Stale: discarded, changing nothing.
    Stale,
    /// The connection cannot continue: close it and offer from a new one.
    Replace,
}

impl Peer {
    /// What the client's offer, from its peer connection `session` (the
    /// `sess-id`), is to this connection. A crossing offer is ignored
    /// here.
    pub fn offer_kind(&mut self, session: u64, now: Instant) -> OfferKind {
        self.expire(now);
        if !self.rtc.is_alive() {
            return OfferKind::Initial;
        }
        match self.remote_session {
            None if self.pending.is_some() => {
                self.ignoring = true;
                OfferKind::Crossing
            }
            None => OfferKind::Initial,
            Some(remote) if remote != session => OfferKind::Initial,
            Some(_) => OfferKind::Renegotiation,
        }
    }

    /// The client's `offer`: answered, unless it collides with the host's
    /// own offer in flight (the host is impolite, §9.4). An offer that
    /// cannot be applied is dropped (`None`), and the connection is as it
    /// was.
    pub fn accept_offer(
        &mut self,
        offer: SdpOffer,
        labels: &[TrackLabel],
        now: Instant,
    ) -> Option<Signal> {
        self.expire(now);
        if self.pending.is_some() {
            self.ignoring = true;
            return None;
        }
        let remote_session = sdp::session_of(&offer);
        let remote_creds = sdp::offer_creds(&offer);
        let answer = match self.rtc.sdp_api().accept_offer(offer) {
            Ok(answer) => answer,
            Err(e) => {
                tracing::debug!(error = %e, "an sfu client's offer was refused");
                return None;
            }
        };
        let answer = self.withhold_unforwarded(answer);
        self.stalled = false;
        self.ignoring = false;
        self.remote_session = Some(remote_session);
        self.remote_creds = remote_creds;
        self.ufrag = sdp::answer_creds(&answer).map(|c| c.ufrag);
        self.relabel(labels);
        Some(Signal::Answer {
            sdp: answer.to_sdp_string(),
            tracks: self.sending_labels(),
        })
    }

    /// The client's `answer` to the host's offer (§9.3, *Initial offers*).
    /// One from another peer connection than the remote description's
    /// cannot be continued. One that does not parse, comes with no offer
    /// of the host's outstanding, or does not fit the offer outstanding is
    /// stale, and the offer stays answerable. str0m consumes the offer
    /// whatever it makes of the answer, and may have changed the
    /// connection before refusing it, so an answer that passes those
    /// checks and that str0m still refuses leaves a connection in no known
    /// state: it is replaced (0028, *Negotiation*).
    pub fn accept_answer(
        &mut self,
        sdp: &str,
        labels: &[TrackLabel],
        now: Instant,
    ) -> AnswerOutcome {
        self.expire(now);
        let Ok(answer) = SdpAnswer::from_sdp_string(sdp) else {
            return AnswerOutcome::Stale;
        };
        let session = sdp::answer_session(&answer);
        if self.remote_session.is_some_and(|r| r != session) {
            return AnswerOutcome::Replace;
        }
        let Some(pending) = &self.pending else {
            return AnswerOutcome::Stale;
        };
        if let Err(e) = sdp::check_answer(&answer, &pending.offer, self.remote_creds.as_ref()) {
            tracing::debug!(error = %e, "a stale sfu answer was discarded");
            return AnswerOutcome::Stale;
        }
        let Some(Pending { pending, .. }) = self.pending.take() else {
            return AnswerOutcome::Stale;
        };
        let creds = sdp::answer_creds(&answer);
        if let Err(e) = self.rtc.sdp_api().accept_answer(pending, answer) {
            tracing::warn!(error = %e, "str0m refused an sfu answer that fit its offer");
            return AnswerOutcome::Replace;
        }
        self.stalled = false;
        self.ignoring = false;
        self.remote_session = Some(session);
        self.remote_creds = creds;
        self.relabel(labels);
        let mut opened = Vec::new();
        self.tracks_out.retain_mut(|t| match t.state {
            OutState::Negotiating(m) => {
                t.state = OutState::Open(m);
                if route::kind_of(t.source) == MediaKind::Video {
                    opened.push(t.from.clone());
                }
                true
            }
            OutState::NegotiatingStop(_) => false,
            _ => true,
        });
        AnswerOutcome::Applied(opened)
    }

    /// The host's offer `seq` did not reach the client: roll it back, if
    /// it is still the one in flight, and wait for the client. (It is
    /// reported after the fact, so a later offer may be in flight by
    /// then; that one is left alone.)
    pub fn undelivered(&mut self, seq: u64) {
        if self.pending.as_ref().is_some_and(|p| p.seq == seq) {
            self.rollback();
            self.stalled = true;
        }
    }

    /// The client resumed (§9.3, *Reconnecting*): abandon any negotiation
    /// in progress and offer nothing until the rejoiner's offer is
    /// answered. `false` if the connection has no remote description (an
    /// initial offer of the host's is unanswered): it is to be closed.
    pub fn follow_resume(&mut self) -> bool {
        if self.remote_session.is_none() {
            return false;
        }
        self.rollback();
        self.stalled = true;
        self.ignoring = false;
        true
    }

    /// Bring the forwarded sections in line with `wanted`: the received
    /// tracks of the other participants this client should get now.
    pub fn reconcile(&mut self, wanted: &HashMap<TrackKey, TrackSource>) {
        self.tracks_out.retain_mut(|t| {
            let want = wanted.contains_key(&t.from);
            match (t.state, want) {
                (OutState::ToOpen, false) => false,
                (OutState::Open(m), false) => {
                    t.state = OutState::ToStop(m);
                    true
                }
                (OutState::ToStop(m), true) => {
                    t.state = OutState::Open(m);
                    true
                }
                _ => true,
            }
        });
        for (key, source) in wanted {
            let held = self
                .tracks_out
                .iter()
                .any(|t| &t.from == key && !matches!(t.state, OutState::NegotiatingStop(_)));
            if !held {
                self.tracks_out.push(OutTrack {
                    from: key.clone(),
                    source: *source,
                    state: OutState::ToOpen,
                    last_keyframe_request: None,
                    pick: Pick::default(),
                });
            }
        }
    }

    /// The host's own offer, with its number, when its forwarded sections
    /// differ from what was negotiated and it may offer now (§9.4: the
    /// host renegotiates whenever that set changes).
    pub fn negotiate(&mut self, now: Instant) -> Option<(Signal, u64)> {
        self.expire(now);
        if self.remote_session.is_none()
            || self.stalled
            || self.pending.is_some()
            || !self.rtc.is_alive()
        {
            return None;
        }
        let changed = self
            .tracks_out
            .iter()
            .any(|t| matches!(t.state, OutState::ToOpen | OutState::ToStop(_)));
        if !changed {
            return None;
        }
        let mut change = self.rtc.sdp_api();
        stage(&mut change, &mut self.tracks_out);
        if !change.has_changes() {
            return None;
        }
        let (offer, pending) = change.apply()?;
        Some(self.sent(offer, pending, now))
    }

    /// The host's initial offer from this new connection, which replaces
    /// one the client's answer could not continue (§9.4 *SFU*: "the host
    /// makes an initial offer only to replace a peer connection"). It
    /// carries the sections forwarded to the client, staged by
    /// [`Self::reconcile`] beforehand; the client renegotiates to add what
    /// it sends. With nothing to forward it carries one receive-only audio
    /// section instead: a description with no section sets up no
    /// transport, and str0m makes none (0028, *Negotiation*).
    pub fn initial_offer(&mut self, now: Instant) -> Option<(Signal, u64)> {
        if self.remote_session.is_some() || self.pending.is_some() {
            return None;
        }
        let mut change = self.rtc.sdp_api();
        stage(&mut change, &mut self.tracks_out);
        if !change.has_changes() {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, pending) = change.apply()?;
        self.ufrag = sdp::offer_creds(&offer).map(|c| c.ufrag);
        Some(self.sent(offer, pending, now))
    }

    /// Record the host's `offer` as the one in flight, and say it.
    fn sent(&mut self, offer: SdpOffer, pending: SdpPendingOffer, now: Instant) -> (Signal, u64) {
        self.offers += 1;
        let signal = Signal::Offer {
            sdp: offer.to_sdp_string(),
            tracks: self.sending_labels(),
        };
        self.pending = Some(Pending {
            pending,
            offer,
            since: now,
            seq: self.offers,
        });
        (signal, self.offers)
    }

    /// Drop the host's offer in flight if its answer is overdue.
    fn expire(&mut self, now: Instant) {
        // A host initial offer (no remote description yet) stays
        // answerable however late its answer: rolled back, it would leave
        // a connection with no transport and nothing to renegotiate. A
        // resume or the client's own initial offer replaces it instead.
        if self.remote_session.is_some()
            && self
                .pending
                .as_ref()
                .is_some_and(|p| now.saturating_duration_since(p.since) >= self.answer_timeout)
        {
            self.rollback();
            self.stalled = true;
        }
    }

    /// `answer` with send withheld from every section the host forwards
    /// no track on (§9.3, *Reconnecting*, lost-conn/ofscp#77; RFC 9429
    /// §5.3.1). str0m answers a section an offer adds by inverting the
    /// offer's direction, so a `recvonly` section the host does not hold
    /// would be answered `sendonly` with nothing behind it and no `tracks`
    /// label. A rejoiner offers just that when it applied a host offer the
    /// host then rolled back. Such a section is answered `inactive` (or
    /// `recvonly`, where the client sends on it), as JSEP answers a
    /// transceiver created by a remote offer, and str0m's own direction is
    /// set to match so its later offers say the same. The direction change
    /// needs no offer of its own: this answer carries it, so the
    /// [`SdpApi`] used to make it is dropped unapplied. The host's
    /// renegotiation afterwards opens whatever it still forwards.
    fn withhold_unforwarded(&mut self, answer: SdpAnswer) -> SdpAnswer {
        let sending: HashSet<Mid> = self
            .tracks_out
            .iter()
            .filter_map(|t| t.state.sending_mid())
            .collect();
        let mut sdp = (*answer).clone();
        let mut api = self.rtc.sdp_api();
        let mut changed = false;
        for m in &mut sdp.media_lines {
            let dir = m.direction();
            if !m.typ.is_media() || m.disabled || !dir.is_sending() || sending.contains(&m.mid()) {
                continue;
            }
            let to = if dir.is_receiving() {
                Direction::RecvOnly
            } else {
                Direction::Inactive
            };
            m.set_direction(to);
            api.set_direction(m.mid(), to);
            changed = true;
        }
        drop(api);
        if changed {
            SdpAnswer::from(sdp)
        } else {
            answer
        }
    }

    /// Forget the host's offer in flight. Nothing of it was applied
    /// (str0m applies an offer's changes only with its answer), so its
    /// sections go back to what they were waiting for.
    fn rollback(&mut self) {
        self.pending = None;
        for t in &mut self.tracks_out {
            t.state = match t.state {
                OutState::Negotiating(_) => OutState::ToOpen,
                OutState::NegotiatingStop(m) => OutState::ToStop(m),
                s => s,
            };
        }
    }
}

/// Put the forwarded sections' wanted changes into `change`: open those
/// to open, stop those to stop.
fn stage(change: &mut SdpApi<'_>, tracks: &mut [OutTrack]) {
    for t in tracks {
        match t.state {
            OutState::ToOpen => {
                // The stream id names the sender, as `tracks` does.
                let stream = Some(t.from.session.to_string());
                let mid = change.add_media(
                    route::kind_of(t.source),
                    Direction::SendOnly,
                    stream,
                    None,
                    None,
                );
                t.state = OutState::Negotiating(mid);
            }
            OutState::ToStop(m) => {
                change.stop_media(m);
                t.state = OutState::NegotiatingStop(m);
            }
            _ => {}
        }
    }
}
