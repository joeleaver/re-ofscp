//! One participant's peer connection with the host (§9.4, *SFU*): a str0m
//! [`Rtc`] in ICE-lite mode, the sections it receives from the client
//! (labelled by the client's `tracks`), and the sections it forwards to
//! it, with their negotiation state.
//!
//! How it negotiates is in [`negotiation`]: the client's offers and
//! answers, the host's own offers, and following a rejoiner (§9.3, §9.4).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{IceCandidate, SessionId, TrackLabel};
use str0m::bwe::Bitrate;
use str0m::media::{KeyframeRequestKind, MediaData, Mid};
use str0m::net::Protocol;
use str0m::{Candidate, IceCreds, Input, Output, Rtc, RtcError};

use self::negotiation::{OutTrack, Pending};
use super::layers::Ladder;
use super::roster::MediaFlags;

mod forward;
mod keyframes;
mod negotiation;
mod received;

pub use self::forward::Forwarded;
pub use self::negotiation::{ANSWER_TIMEOUT, AnswerOutcome, OfferKind};
pub use self::received::InTrack;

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
    /// The `sess-id` of the client's peer connection: of the remote
    /// description, once the connection has one.
    remote_session: Option<u64>,
    /// The client's ICE credentials, as its last description gave them.
    remote_creds: Option<IceCreds>,
    /// The host's ICE username fragment, once it answered or offered.
    ufrag: Option<String>,
    /// The host's last offer was rolled back, or the client resumed: the
    /// host offers nothing until it has answered the client's next offer.
    stalled: bool,
    /// The client's last offer was ignored: the candidates that follow it
    /// are dropped until its next description is applied (§9.3).
    ignoring: bool,
    /// The participant's resume count this connection has followed
    /// ([`super::roster::Member::resumes`]).
    pub resumes: u64,
    deadline: Option<Instant>,
    answer_timeout: Duration,
    /// The bandwidth to the client, as str0m's TWCC estimate last gave it.
    estimate: Option<u64>,
    /// The minimum and desired bitrates the estimator was last given.
    bitrate: Option<(u64, u64)>,
    /// How the layers forwarded to it step up and down.
    pub(crate) ladder: Ladder,
}

impl Peer {
    /// Connection `conn`, for a participant of `call` with `flags`,
    /// whose one host candidate is `public` (0028, *How it forwards*),
    /// and whose host offers are rolled back after `answer_timeout`
    /// unanswered. Its bandwidth estimate starts at `initial_estimate`
    /// bits per second.
    pub fn new(
        conn: u64,
        call: LocalId,
        flags: MediaFlags,
        public: SocketAddr,
        answer_timeout: Duration,
        initial_estimate: u64,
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
            // TWCC bandwidth estimation, which picks the layers a
            // receiver can take (0028, *Measured bandwidth decides*).
            .enable_bwe(Some(Bitrate::bps(initial_estimate)))
            // The estimate as it is: str0m's smoothing reports the plain
            // mean of the distinct values of the last 3 s, so a few probe
            // results from the start of a connection would hold it far
            // under the link for seconds. The layers' own hysteresis
            // (`layers::Ladder`) keeps a noisy estimate from flapping them.
            .set_bwe_smoothing(false)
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
            remote_creds: None,
            ufrag: None,
            stalled: false,
            ignoring: false,
            resumes: 0,
            deadline: None,
            answer_timeout,
            estimate: None,
            bitrate: None,
            ladder: Ladder::default(),
        })
    }

    /// Whether the connection still lives.
    pub fn is_alive(&self) -> bool {
        self.rtc.is_alive()
    }

    /// The host's ICE username fragment, once it answered or offered.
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

    /// Send the keyframe requests put off until `now`, and advance the
    /// connection's clock to `now` if it asked to be woken.
    pub fn tick(&mut self, now: Instant) {
        self.send_due_keyframe_requests(now);
        if self.deadline.is_none_or(|d| d <= now) {
            self.input(Input::Timeout(now));
        }
    }

    /// When the connection next wants [`Self::tick`].
    pub fn deadline(&self) -> Option<Instant> {
        // A host initial offer never expires ([`Self::expire`]).
        let answer = self
            .pending
            .as_ref()
            .filter(|_| self.remote_session.is_some())
            .map(|p| p.due(self.answer_timeout));
        [self.deadline, answer, self.keyframe_deadline()]
            .into_iter()
            .flatten()
            .min()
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
                    str0m::Event::EgressBitrateEstimate(kind) => self.estimated(&kind),
                    _ => {}
                },
                Err(e) => {
                    tracing::debug!(error = %e, "an sfu peer connection failed");
                    self.rtc.disconnect();
                }
            }
        }
    }

    /// A trickled candidate from the client (§9.4). The end-of-candidates
    /// marker and a candidate that does not parse change nothing: an
    /// ICE-lite host only answers checks, and learns the client's address
    /// from them. A candidate reaching a connection with no remote
    /// description, following an offer the host ignored, or naming
    /// another ICE username fragment than the client's description gave
    /// belongs to a connection the client closed or an offer the host
    /// ignored, and is dropped (§9.3, *Initial offers*).
    pub fn add_candidate(&mut self, candidate: &IceCandidate) {
        if candidate.is_end() || self.remote_session.is_none() || self.ignoring {
            return;
        }
        if let (Some(ufrag), Some(creds)) = (&candidate.username_fragment, &self.remote_creds)
            && *ufrag != creds.ufrag
        {
            return;
        }
        let line = candidate.candidate.trim_start_matches("a=");
        match Candidate::from_sdp_string(line) {
            Ok(c) if c.proto() == Protocol::Udp => self.rtc.add_remote_candidate(c),
            Ok(_) => {}
            Err(e) => tracing::debug!(error = %e, "an sfu client's candidate was refused"),
        }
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
}
