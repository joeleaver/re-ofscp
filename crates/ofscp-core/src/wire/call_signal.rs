//! Call signalling payloads (spec §9.4): SDP descriptions, ICE candidates,
//! track labels, and the signal a `call.signal` command or event carries.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use super::{SFU_ADDRESS, SessionId, some};

/// A string the schema requires at least one character of (`sdp`, `mid`):
/// an empty one is malformed, answered `bad_request` (§9.4).
fn non_empty<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s = String::deserialize(d)?;
    if s.is_empty() {
        Err(serde::de::Error::invalid_length(
            0,
            &"at least one character",
        ))
    } else {
        Ok(s)
    }
}

/// Whether a description is an offer or an answer. Sent by clients, with
/// values the spec fixes, so closed (docs/decisions/0013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SdpType {
    /// An offer.
    Offer,
    /// An answer.
    Answer,
}

/// An SDP description, as W3C `RTCSessionDescriptionInit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDescription {
    /// `offer` or `answer`.
    #[serde(rename = "type")]
    pub kind: SdpType,
    /// The SDP text, never empty.
    #[serde(deserialize_with = "non_empty")]
    pub sdp: String,
}

/// An ICE candidate, as W3C `RTCIceCandidateInit`. An empty `candidate`
/// marks the end of candidates (§9.4). A `null` member reads as absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IceCandidate {
    /// The candidate line, or empty for the end of candidates.
    pub candidate: String,
    /// The media section it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_mid: Option<String>,
    /// The index of that section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdp_m_line_index: Option<u32>,
    /// The ICE user fragment it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_fragment: Option<String>,
}

impl IceCandidate {
    /// Whether this marks the end of candidates.
    pub fn is_end(&self) -> bool {
        self.candidate.is_empty()
    }
}

/// What a media section carries (§9.4). Sent by clients, with values the
/// spec fixes, so closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TrackSource {
    /// Voice.
    Microphone,
    /// A camera.
    Camera,
    /// A screen share's video.
    Screen,
    /// A screen share's audio.
    ScreenAudio,
}

impl TrackSource {
    /// Whether it counts against a call's video cap (§9.5).
    pub fn is_video(self) -> bool {
        matches!(self, Self::Camera | Self::Screen)
    }
}

/// What one media section of a description carries (§9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackLabel {
    /// The section's `mid`, never empty.
    #[serde(deserialize_with = "non_empty")]
    pub mid: String,
    /// What it carries.
    pub source: TrackSource,
    /// In an sfu call, set by the host on each forwarded section: whose
    /// track it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
}

/// Where a signal goes, or where it came from (§9.4): a participant's
/// session, or the host's forwarding unit (`sfu`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SignalPeer {
    /// The host's forwarding unit (sfu calls only).
    Sfu,
    /// A participant.
    Session(SessionId),
}

/// An empty signal address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a signal address is a session id or `sfu`")]
pub struct InvalidSignalPeer;

impl TryFrom<String> for SignalPeer {
    type Error = InvalidSignalPeer;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if s == SFU_ADDRESS {
            Ok(Self::Sfu)
        } else {
            SessionId::try_from(s)
                .map(Self::Session)
                .map_err(|_| InvalidSignalPeer)
        }
    }
}

impl From<SignalPeer> for String {
    fn from(peer: SignalPeer) -> Self {
        match peer {
            SignalPeer::Sfu => SFU_ADDRESS.to_owned(),
            SignalPeer::Session(id) => id.into(),
        }
    }
}

impl fmt::Display for SignalPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sfu => f.write_str(SFU_ADDRESS),
            Self::Session(id) => id.fmt(f),
        }
    }
}

/// The signal itself (§9.4): on the wire, `kind` with a `description` and
/// `tracks` for an offer or answer, or a `candidate` for `ice`. Decoding
/// refuses a description whose `type` differs from `kind`, an offer or
/// answer without `tracks`, and `ice` without a candidate, as the
/// `ws/call-signal*.json` schemas do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// An SDP offer.
    Offer {
        /// The SDP text.
        sdp: String,
        /// What each media section carries.
        tracks: Vec<TrackLabel>,
    },
    /// An SDP answer.
    Answer {
        /// The SDP text.
        sdp: String,
        /// What each media section carries.
        tracks: Vec<TrackLabel>,
    },
    /// An ICE candidate, or the end of candidates.
    Ice {
        /// The candidate.
        candidate: IceCandidate,
    },
}

/// `kind` on the wire: closed, as clients send it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum SignalKind {
    Offer,
    Answer,
    Ice,
}

/// The members a [`Signal`] occupies in a `call.signal` frame. A present
/// member must hold a value: the schema gives `null` no meaning.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RawSignal {
    pub(crate) kind: SignalKind,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) description: Option<SessionDescription>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) candidate: Option<IceCandidate>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) tracks: Option<Vec<TrackLabel>>,
}

/// Why a received signal was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSignal {
    /// An offer or answer without a description of its own `type`.
    #[error("an {0} needs a description of type {0}")]
    Description(&'static str),
    /// An offer or answer without `tracks`.
    #[error("an offer or answer needs tracks")]
    Tracks,
    /// `ice` without a candidate.
    #[error("ice needs a candidate")]
    Candidate,
}

impl TryFrom<RawSignal> for Signal {
    type Error = InvalidSignal;

    fn try_from(raw: RawSignal) -> Result<Self, Self::Error> {
        let sdp = |want: SdpType, name| match raw.description.clone() {
            Some(d) if d.kind == want => Ok(d.sdp),
            _ => Err(InvalidSignal::Description(name)),
        };
        match raw.kind {
            SignalKind::Offer => Ok(Self::Offer {
                sdp: sdp(SdpType::Offer, "offer")?,
                tracks: raw.tracks.ok_or(InvalidSignal::Tracks)?,
            }),
            SignalKind::Answer => Ok(Self::Answer {
                sdp: sdp(SdpType::Answer, "answer")?,
                tracks: raw.tracks.ok_or(InvalidSignal::Tracks)?,
            }),
            SignalKind::Ice => Ok(Self::Ice {
                candidate: raw.candidate.ok_or(InvalidSignal::Candidate)?,
            }),
        }
    }
}

impl From<Signal> for RawSignal {
    fn from(signal: Signal) -> Self {
        let described = |kind, sdp_kind, sdp, tracks| Self {
            kind,
            description: Some(SessionDescription {
                kind: sdp_kind,
                sdp,
            }),
            candidate: None,
            tracks: Some(tracks),
        };
        match signal {
            Signal::Offer { sdp, tracks } => {
                described(SignalKind::Offer, SdpType::Offer, sdp, tracks)
            }
            Signal::Answer { sdp, tracks } => {
                described(SignalKind::Answer, SdpType::Answer, sdp, tracks)
            }
            Signal::Ice { candidate } => Self {
                kind: SignalKind::Ice,
                description: None,
                candidate: Some(candidate),
                tracks: None,
            },
        }
    }
}
