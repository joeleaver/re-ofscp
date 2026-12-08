//! One participant's peer connection with the host (§9.4, *SFU*): a str0m
//! [`Rtc`] in ICE-lite mode, the sections it receives from the client
//! (labelled by the client's `tracks`), and the sections it forwards to
//! it, with their negotiation state.
//!
//! **Negotiation.** The client offers first; the host answers. After that
//! the host offers whenever the set of forwarded sections changes. The
//! host is *impolite*: an offer from the client that collides with one of
//! the host's in flight is ignored, and the polite client rolls its own
//! back and answers the host's (§9.4). Two things would leave the host
//! waiting forever for an answer, and both roll its offer back:
//!
//! * the offer could not be delivered (the client is suspended, §9.3);
//! * no answer came within its answer timeout ([`ANSWER_TIMEOUT`] by
//!   default).
//!
//! Either way the peer then *stalls*: the host offers again only after
//! the client signals again (its own offer, after a resume, §9.4 "the
//! sender restarts negotiation when that peer resumes"), so a client that
//! cannot answer is not sent offer after offer.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{IceCandidate, SessionId, Signal, TrackLabel, TrackSource};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::media::{Direction, KeyframeRequestKind, MediaData, MediaKind, Mid};
use str0m::net::Protocol;
use str0m::{Candidate, Input, Output, Rtc, RtcError};

use super::roster::MediaFlags;
use super::{route, sdp};

/// How long the host waits for the answer to its offer.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// The fewest time between two keyframe requests for one received track,
/// and between two a receiver may have passed on for one forwarded
/// section.
const KEYFRAME_INTERVAL: Duration = Duration::from_secs(1);

/// A received track: one section of one sender's connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrackKey {
    /// The sender's session.
    pub session: SessionId,
    /// Which of its connections (a new initial offer replaces one,
    /// §9.3), so a section of the old one is never taken for the new
    /// one's section at the same `mid`.
    pub conn: u64,
    /// The section's `mid` on the sender's connection.
    pub mid: Mid,
}

/// A section the client sends, as its `tracks` labelled it.
#[derive(Debug)]
pub struct InTrack {
    /// What it carries.
    pub source: TrackSource,
    /// When a keyframe was last asked of it.
    last_keyframe_request: Option<Instant>,
}

/// A section the host forwards to the client.
#[derive(Debug)]
struct OutTrack {
    from: TrackKey,
    source: TrackSource,
    state: OutState,
    /// When the client's last keyframe request on it was passed on.
    last_keyframe_request: Option<Instant>,
}

/// The host's offer in flight.
#[derive(Debug)]
struct Pending {
    offer: SdpPendingOffer,
    since: Instant,
    /// Its number on this connection (see [`Peer::undelivered`]).
    seq: u64,
}

/// Where a forwarded section is in its negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutState {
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
    fn sending_mid(self) -> Option<Mid> {
        match self {
            Self::Negotiating(m) | Self::Open(m) | Self::ToStop(m) => Some(m),
            Self::ToOpen | Self::NegotiatingStop(_) => None,
        }
    }
}

/// Something the peer's connection produced.
#[derive(Debug)]
pub enum PeerEvent {
    /// A datagram to send.
    Transmit(SocketAddr, Vec<u8>),
    /// Media the client sent (boxed: a frame's metadata dwarfs the other
    /// variants).
    Media(Box<MediaData>),
    /// The client asked for a keyframe on a forwarded section.
    Keyframe(Mid, KeyframeRequestKind),
}

/// One participant's connection with the forwarding unit.
#[derive(Debug)]
pub struct Peer {
    /// Which connection of the unit's this is.
    pub conn: u64,
    /// Its call.
    pub call: LocalId,
    /// Its flags, as the roster holds them.
    pub flags: MediaFlags,
    rtc: Rtc,
    /// The sections the client sends, by `mid`.
    pub tracks_in: HashMap<Mid, InTrack>,
    tracks_out: Vec<OutTrack>,
    pending: Option<Pending>,
    /// How many offers the host has made.
    offers: u64,
    /// The `sess-id` of the client's peer connection, once it offered.
    remote_session: Option<u64>,
    /// The host's ICE username fragment, once it answered.
    ufrag: Option<String>,
    /// The host has answered the client's first offer.
    answered: bool,
    /// The host's last offer was rolled back; it waits for the client.
    stalled: bool,
    deadline: Option<Instant>,
    answer_timeout: Duration,
}

impl Peer {
    /// Connection `conn`, for a participant of `call` with `flags`,
    /// whose one host candidate is `public` (0028, *How it forwards*),
    /// and whose host offers are rolled back after `answer_timeout`
    /// unanswered.
    pub fn new(
        conn: u64,
        call: LocalId,
        flags: MediaFlags,
        public: SocketAddr,
        answer_timeout: Duration,
        now: Instant,
    ) -> Result<Self, RtcError> {
        // The codecs §9.4 has every client support: Opus, VP8 and H.264,
        // so any receiver can play what it is forwarded ("MAY restrict
        // the set it accepts").
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .clear_codecs()
            .enable_opus(true, false)
            .enable_vp8(true)
            .enable_h264(true)
            .build(now);
        let candidate = Candidate::host(public, "udp")?;
        rtc.add_local_candidate(candidate);
        Ok(Self {
            conn,
            call,
            flags,
            rtc,
            tracks_in: HashMap::new(),
            tracks_out: Vec::new(),
            pending: None,
            offers: 0,
            remote_session: None,
            ufrag: None,
            answered: false,
            stalled: false,
            deadline: None,
            answer_timeout,
        })
    }

    /// Whether the connection still lives.
    pub fn is_alive(&self) -> bool {
        self.rtc.is_alive()
    }

    /// The `sess-id` of the client's peer connection, once it offered.
    pub fn remote_session(&self) -> Option<u64> {
        self.remote_session
    }

    /// The host's ICE username fragment, once it answered.
    pub fn ufrag(&self) -> Option<&str> {
        self.ufrag.as_deref()
    }

    /// Whether `input` is this connection's.
    pub fn accepts(&self, input: &Input<'_>) -> bool {
        self.rtc.accepts(input)
    }

    /// Feed `input` to the connection. An error ends it.
    pub fn input(&mut self, input: Input<'_>) {
        if let Err(e) = self.rtc.handle_input(input) {
            tracing::debug!(error = %e, "an sfu peer connection failed");
            self.rtc.disconnect();
        }
        self.deadline = None;
    }

    /// Advance the connection's clock to `now`, if it asked to be woken.
    pub fn tick(&mut self, now: Instant) {
        if self.deadline.is_none_or(|d| d <= now) {
            self.input(Input::Timeout(now));
        }
    }

    /// When the connection next wants [`Self::tick`].
    pub fn deadline(&self) -> Option<Instant> {
        let answer = self.pending.as_ref().map(|p| p.since + self.answer_timeout);
        match (self.deadline, answer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Everything the connection has to say, until it next waits.
    pub fn drain(&mut self, events: &mut Vec<PeerEvent>) {
        while self.rtc.is_alive() {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.deadline = Some(t);
                    return;
                }
                Ok(Output::Transmit(t)) => {
                    events.push(PeerEvent::Transmit(t.destination, t.contents.to_vec()));
                }
                Ok(Output::Event(e)) => match e {
                    str0m::Event::MediaData(data) => events.push(PeerEvent::Media(Box::new(data))),
                    str0m::Event::KeyframeRequest(req) => {
                        events.push(PeerEvent::Keyframe(req.mid, req.kind));
                    }
                    _ => {}
                },
                Err(e) => {
                    tracing::debug!(error = %e, "an sfu peer connection failed");
                    self.rtc.disconnect();
                }
            }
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
            return None;
        }
        let remote_session = sdp::session_of(&offer);
        let answer = match self.rtc.sdp_api().accept_offer(offer) {
            Ok(answer) => answer,
            Err(e) => {
                tracing::debug!(error = %e, "an sfu client's offer was refused");
                return None;
            }
        };
        self.answered = true;
        self.stalled = false;
        self.remote_session = Some(remote_session);
        self.ufrag = sdp::local_ufrag(&answer);
        self.relabel(labels);
        Some(Signal::Answer {
            sdp: answer.to_sdp_string(),
            tracks: self.sending_labels(),
        })
    }

    /// The client's `answer` to the host's offer. Returns the forwarded
    /// video sections it opened, whose senders should send a keyframe.
    pub fn accept_answer(&mut self, sdp: &str, labels: &[TrackLabel]) -> Vec<TrackKey> {
        let Some(Pending { offer: pending, .. }) = self.pending.take() else {
            // No offer of ours is waiting (it timed out, or this is a
            // stray): nothing to apply.
            return Vec::new();
        };
        let applied = SdpAnswer::from_sdp_string(sdp)
            .map_err(|e| e.to_string())
            .and_then(|answer| {
                self.rtc
                    .sdp_api()
                    .accept_answer(pending, answer)
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = applied {
            tracing::debug!(error = %e, "an sfu client's answer was refused");
            self.rollback();
            self.stalled = true;
            return Vec::new();
        }
        self.stalled = false;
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
        opened
    }

    /// A trickled candidate from the client (§9.4). The end-of-candidates
    /// marker and a candidate that does not parse change nothing: an
    /// ICE-lite host only answers checks, and learns the client's address
    /// from them.
    pub fn add_candidate(&mut self, candidate: &IceCandidate) {
        if candidate.is_end() {
            return;
        }
        let line = candidate.candidate.trim_start_matches("a=");
        match Candidate::from_sdp_string(line) {
            Ok(c) if c.proto() == Protocol::Udp => self.rtc.add_remote_candidate(c),
            Ok(_) => {}
            Err(e) => tracing::debug!(error = %e, "an sfu client's candidate was refused"),
        }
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
                });
            }
        }
    }

    /// The host's own offer, with its number, when its forwarded sections
    /// differ from what was negotiated and it may offer now (§9.4: the
    /// host renegotiates whenever that set changes).
    pub fn negotiate(&mut self, now: Instant) -> Option<(Signal, u64)> {
        self.expire(now);
        if !self.answered || self.stalled || self.pending.is_some() || !self.rtc.is_alive() {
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
        for t in &mut self.tracks_out {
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
        if !change.has_changes() {
            return None;
        }
        let (offer, pending) = change.apply()?;
        self.offers += 1;
        self.pending = Some(Pending {
            offer: pending,
            since: now,
            seq: self.offers,
        });
        let signal = Signal::Offer {
            sdp: offer.to_sdp_string(),
            tracks: self.sending_labels(),
        };
        Some((signal, self.offers))
    }

    /// The `mid` the host forwards `key` on, once negotiated.
    pub fn open_mid(&self, key: &TrackKey) -> Option<Mid> {
        self.tracks_out.iter().find_map(|t| match t.state {
            OutState::Open(m) | OutState::ToStop(m) if &t.from == key => Some(m),
            _ => None,
        })
    }

    /// The client asked for a keyframe on the forwarded section `mid`:
    /// whose track to ask, unless this client already had one passed on
    /// for it within [`KEYFRAME_INTERVAL`] (a receiver cannot make a
    /// sender produce keyframe after keyframe).
    pub fn keyframe_wanted(&mut self, mid: Mid, now: Instant) -> Option<TrackKey> {
        let track = self
            .tracks_out
            .iter_mut()
            .find(|t| t.state.sending_mid() == Some(mid))?;
        if track
            .last_keyframe_request
            .is_some_and(|t| now.saturating_duration_since(t) < KEYFRAME_INTERVAL)
        {
            return None;
        }
        track.last_keyframe_request = Some(now);
        Some(track.from.clone())
    }

    /// Write `data`, from another participant, on the forwarded section
    /// `mid`. Media the section cannot carry is dropped.
    pub fn write(&mut self, mid: Mid, data: &MediaData) {
        let Some(writer) = self.rtc.writer(mid) else {
            return;
        };
        let Some(pt) = writer.match_params(data.params) else {
            return;
        };
        if let Err(e) = writer.write(pt, data.network_time, data.time, data.data.clone()) {
            tracing::debug!(error = %e, "forwarding to an sfu peer failed");
        }
    }

    /// Ask the client for a keyframe on its section `mid`, at most once a
    /// second (`force` skips that wait: a receiver asked, or one was just
    /// added).
    pub fn request_keyframe(
        &mut self,
        mid: Mid,
        kind: KeyframeRequestKind,
        now: Instant,
        force: bool,
    ) {
        let Some(track) = self.tracks_in.get_mut(&mid) else {
            return;
        };
        if !force
            && track
                .last_keyframe_request
                .is_some_and(|t| now.saturating_duration_since(t) < KEYFRAME_INTERVAL)
        {
            return;
        }
        track.last_keyframe_request = Some(now);
        if let Some(mut writer) = self.rtc.writer(mid)
            && let Err(e) = writer.request_keyframe(None, kind)
        {
            tracing::debug!(error = %e, "asking an sfu peer for a keyframe failed");
        }
    }

    /// Re-read the client's `tracks`: the sections it sends, by `mid`. A
    /// label the description does not bear out (no such section, one the
    /// host does not receive on, or a source of the other kind) is
    /// ignored, and a section with no label is not forwarded: whose and
    /// what it is would be unknown (§9.4). Only the first section labelled
    /// with each `source` is taken: a participant sends one microphone,
    /// one camera, one screen and one `screenAudio` (§9.5), and
    /// `maxVideoTracks` counts them so (§9.1). The others are not
    /// forwarded.
    fn relabel(&mut self, labels: &[TrackLabel]) {
        let mut tracks: HashMap<Mid, InTrack> = HashMap::new();
        for label in labels {
            if tracks.values().any(|t| t.source == label.source) {
                continue;
            }
            let mid = Mid::from(label.mid.as_str());
            let Some(media) = self.rtc.media(mid) else {
                continue;
            };
            if !media.direction().is_receiving() || media.kind() != route::kind_of(label.source) {
                continue;
            }
            let last_keyframe_request = self
                .tracks_in
                .get(&mid)
                .filter(|t| t.source == label.source)
                .and_then(|t| t.last_keyframe_request);
            tracks.insert(
                mid,
                InTrack {
                    source: label.source,
                    last_keyframe_request,
                },
            );
        }
        self.tracks_in = tracks;
    }

    /// The `tracks` of the host's description: every section it sends on,
    /// with whose track it carries (§9.4).
    fn sending_labels(&self) -> Vec<TrackLabel> {
        self.tracks_out
            .iter()
            .filter_map(|t| {
                t.state.sending_mid().map(|mid| TrackLabel {
                    mid: mid.to_string(),
                    source: t.source,
                    session: Some(t.from.session.clone()),
                })
            })
            .collect()
    }

    /// Drop the host's offer in flight if its answer is overdue.
    fn expire(&mut self, now: Instant) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now.saturating_duration_since(p.since) >= self.answer_timeout)
        {
            self.rollback();
            self.stalled = true;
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
