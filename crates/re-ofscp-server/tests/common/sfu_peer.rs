//! A WebRTC client for the forwarding unit's tests (0028, *Testing*): a
//! full (not ICE-lite) str0m peer on its own loopback UDP socket that
//! offers its sections with `tracks` labels, answers the host's offers,
//! sends real RTP, and records what it receives.
//!
//! It runs on the test's own thread: [`ClientPeer::pump`] reads its socket,
//! advances its clock and drains its output.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use ofscp_core::wire::{SessionId, Signal, TrackLabel, TrackSource};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::media::{Direction, Frequency, KeyframeRequestKind, MediaKind, MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

/// One client's connection with the host.
pub struct ClientPeer {
    rtc: Rtc,
    socket: UdpSocket,
    addr: SocketAddr,
    pending: Option<SdpPendingOffer>,
    /// The sections it sends, with what they carry.
    pub sending: Vec<(Mid, TrackSource)>,
    /// The host's labels for the sections it forwards, from its last
    /// description: `mid` -> (source, sender session).
    pub forwarded: HashMap<Mid, (TrackSource, Option<SessionId>)>,
    /// Payloads received, by section.
    pub received: HashMap<Mid, Vec<Vec<u8>>>,
    /// Keyframe requests the host sent it.
    pub keyframe_requests: usize,
    /// ICE and DTLS are up.
    pub connected: bool,
    /// The host's `sess-id`, from the remote description.
    pub remote_session: Option<u64>,
    rtp_time: u64,
}

impl Default for ClientPeer {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientPeer {
    /// A client on a fresh loopback socket.
    pub fn new() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let addr = socket.local_addr().unwrap();
        let mut rtc = Rtc::builder().build(Instant::now());
        rtc.add_local_candidate(Candidate::host(addr, "udp").unwrap());
        Self {
            rtc,
            socket,
            addr,
            pending: None,
            sending: Vec::new(),
            forwarded: HashMap::new(),
            received: HashMap::new(),
            keyframe_requests: 0,
            connected: false,
            remote_session: None,
            rtp_time: 0,
        }
    }

    /// Close its peer connection and start a new one, on the same socket,
    /// that sends nothing yet.
    pub fn reset(&mut self) {
        let mut rtc = Rtc::builder().build(Instant::now());
        rtc.add_local_candidate(Candidate::host(self.addr, "udp").unwrap());
        self.rtc = rtc;
        self.pending = None;
        self.sending.clear();
        self.forwarded.clear();
        self.connected = false;
        self.remote_session = None;
    }

    /// An offer restarting ICE on its connection (a rejoiner's, §9.3).
    pub fn restart(&mut self) -> Signal {
        let mut change = self.rtc.sdp_api();
        change.ice_restart(true);
        let (offer, pending) = change.apply().unwrap();
        self.pending = Some(pending);
        Signal::Offer {
            sdp: offer.to_sdp_string(),
            tracks: self.labels(),
        }
    }

    /// Its own address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// An offer adding a section for each of `sources` (§9.4: the client
    /// offers first, labelling what it sends).
    pub fn offer(&mut self, sources: &[TrackSource]) -> Signal {
        self.offer_as(sources, Direction::SendOnly)
    }

    /// [`ClientPeer::offer`], its sections offered `direction` (a browser
    /// offers `sendrecv` for a track it adds by default).
    pub fn offer_as(&mut self, sources: &[TrackSource], direction: Direction) -> Signal {
        let mut change = self.rtc.sdp_api();
        let mut added = Vec::new();
        for source in sources {
            let kind = match source {
                TrackSource::Camera | TrackSource::Screen => MediaKind::Video,
                TrackSource::Microphone | TrackSource::ScreenAudio => MediaKind::Audio,
            };
            let mid = change.add_media(kind, direction, None, None, None);
            added.push((mid, *source));
        }
        let (offer, pending) = change.apply().unwrap();
        self.pending = Some(pending);
        self.sending.extend(added);
        Signal::Offer {
            sdp: offer.to_sdp_string(),
            tracks: self.labels(),
        }
    }

    /// Take the host's `signal`; the answer to send back, for an offer.
    pub fn take(&mut self, signal: &Signal) -> Option<Signal> {
        match signal {
            Signal::Answer { sdp, tracks } => {
                let answer = SdpAnswer::from_sdp_string(sdp).unwrap();
                self.remote_session = Some(*answer.session.id);
                let pending = self.pending.take().expect("an offer in flight");
                self.rtc.sdp_api().accept_answer(pending, answer).unwrap();
                self.relabel(tracks);
                None
            }
            Signal::Offer { sdp, tracks } => {
                let offer = SdpOffer::from_sdp_string(sdp).unwrap();
                let session = *offer.session.id;
                // An initial offer (§9.3) is answered on a new connection,
                // whichever side is polite; so is one crossing ours (the
                // client is polite in `sfu`).
                if self.remote_session != Some(session)
                    && (self.remote_session.is_some() || self.pending.is_some())
                {
                    self.reset();
                }
                self.remote_session = Some(session);
                // Polite (§9.4): a colliding offer of ours is rolled back.
                self.pending = None;
                let answer = self.rtc.sdp_api().accept_offer(offer).unwrap();
                // Sections of a rolled-back offer of ours never existed.
                let rtc = &self.rtc;
                self.sending.retain(|(mid, _)| rtc.media(*mid).is_some());
                self.relabel(tracks);
                Some(Signal::Answer {
                    sdp: answer.to_sdp_string(),
                    tracks: self.labels(),
                })
            }
            Signal::Ice { .. } => None,
        }
    }

    /// Send `payload` as one frame on its `source` section; `false` if the
    /// section cannot send yet.
    pub fn send(&mut self, source: TrackSource, payload: &[u8]) -> bool {
        let Some(mid) = self.mid_of(source) else {
            return false;
        };
        let Some(writer) = self.rtc.writer(mid) else {
            return false;
        };
        let Some(pt) = writer.payload_params().next().map(|p| p.pt()) else {
            return false;
        };
        let (step, hz) = match source {
            TrackSource::Camera | TrackSource::Screen => (3_000, Frequency::NINETY_KHZ),
            _ => (960, Frequency::FORTY_EIGHT_KHZ),
        };
        self.rtp_time += step;
        let time = MediaTime::new(self.rtp_time, hz);
        writer
            .write(pt, Instant::now(), time, payload.to_vec())
            .is_ok()
    }

    /// Ask the host for a keyframe on the forwarded section `mid` (a PLI);
    /// `false` if it cannot yet.
    pub fn request_keyframe(&mut self, mid: Mid) -> bool {
        self.rtc
            .writer(mid)
            .is_some_and(|mut w| w.request_keyframe(None, KeyframeRequestKind::Pli).is_ok())
    }

    /// The section it sends `source` on.
    pub fn mid_of(&self, source: TrackSource) -> Option<Mid> {
        self.sending
            .iter()
            .find(|(_, s)| *s == source)
            .map(|(m, _)| *m)
    }

    /// The forwarded section carrying `session`'s `source`, if any.
    pub fn forwarded_mid(&self, session: &SessionId, source: TrackSource) -> Option<Mid> {
        self.forwarded
            .iter()
            .find(|(_, (s, from))| *s == source && from.as_ref() == Some(session))
            .map(|(m, _)| *m)
    }

    /// The payloads received from `session`'s `source`.
    pub fn got(&self, session: &SessionId, source: TrackSource) -> usize {
        self.forwarded_mid(session, source)
            .and_then(|m| self.received.get(&m))
            .map_or(0, Vec::len)
    }

    /// Everything received, across every section.
    pub fn got_total(&self) -> usize {
        self.received.values().map(Vec::len).sum()
    }

    /// Read its socket, run its clock, and send what it has to.
    pub fn pump(&mut self) {
        let mut buf = vec![0_u8; 2048];
        while let Ok((n, source)) = self.socket.recv_from(&mut buf) {
            let Ok(receive) = Receive::new(Protocol::Udp, source, self.addr, &buf[..n]) else {
                continue;
            };
            let input = Input::Receive(Instant::now(), receive);
            if self.rtc.accepts(&input) {
                self.rtc.handle_input(input).unwrap();
            }
        }
        self.rtc
            .handle_input(Input::Timeout(Instant::now()))
            .unwrap();
        loop {
            match self.rtc.poll_output().unwrap() {
                Output::Timeout(_) => break,
                Output::Transmit(t) => {
                    let _ = self.socket.send_to(&t.contents, t.destination);
                }
                Output::Event(e) => match e {
                    Event::Connected => self.connected = true,
                    Event::MediaData(data) => {
                        self.received
                            .entry(data.mid)
                            .or_default()
                            .push(data.data.to_vec());
                    }
                    Event::KeyframeRequest(_) => self.keyframe_requests += 1,
                    _ => {}
                },
            }
        }
    }

    /// Its `tracks`: every section it sends on.
    fn labels(&self) -> Vec<TrackLabel> {
        self.sending
            .iter()
            .map(|(mid, source)| TrackLabel {
                mid: mid.to_string(),
                source: *source,
                session: None,
            })
            .collect()
    }

    /// Note the host's labels for what it forwards.
    fn relabel(&mut self, tracks: &[TrackLabel]) {
        self.forwarded = tracks
            .iter()
            .map(|t| (Mid::from(t.mid.as_str()), (t.source, t.session.clone())))
            .collect();
    }
}

/// A VP8 keyframe-shaped payload (so any depacketizer takes it whole),
/// tagged with `tag`.
pub fn vp8_frame(tag: u8) -> Vec<u8> {
    let mut frame = vec![0x10, 0x02, 0x00, 0x9d, 0x01, 0x2a, 0x40, 0x01, 0xf0, 0x00];
    frame.extend(std::iter::repeat_n(tag, 200));
    frame
}

/// An Opus-sized audio payload tagged with `tag`.
pub fn opus_frame(tag: u8) -> Vec<u8> {
    vec![tag; 80]
}
