//! What a [`Peer`]'s client sends: its sections, the simulcast layers
//! each arrives on, their measured bitrates, and the keyframes the host
//! asks of them (§9.4; 0028, **Simulcast**, *Keyframes*).

use std::collections::HashMap;
use std::time::Instant;

use ofscp_core::wire::TrackSource;
use str0m::media::{KeyframeRequestKind, MediaData, MediaKind, Mid, Rid};

use super::Peer;
use super::keyframes::Asks;
use crate::calls::sfu::layers::{Meter, Rate};
use crate::calls::sfu::route;

/// The most simulcast layers taken from one section. RFC 8853 senders use
/// two or three; media on further `rid`s is not forwarded, so a sender
/// cannot make the host track any number of them.
pub const MAX_LAYERS: usize = 4;

/// A section the client sends, as its `tracks` labelled it.
#[derive(Debug)]
pub struct InTrack {
    /// What it carries.
    pub source: TrackSource,
    /// The layers it arrives on, by `rid` (`None`: not simulcast), with
    /// their bitrates.
    meters: HashMap<Option<Rid>, Meter>,
    /// The keyframes asked of its layers.
    asks: Asks,
}

impl InTrack {
    /// A section carrying `source`, nothing received on it yet.
    pub(super) fn new(source: TrackSource) -> Self {
        Self {
            source,
            meters: HashMap::new(),
            asks: Asks::default(),
        }
    }
}

impl Peer {
    /// Note `data`, received from the client, and say whether it may be
    /// forwarded: it must be on a labelled section, a `rid` only on video
    /// (§9.4 has a client send its camera and screen as simulcast, never
    /// its audio), and on one of the section's first [`MAX_LAYERS`]
    /// layers.
    pub fn received(&mut self, data: &MediaData, now: Instant) -> bool {
        let Some(track) = self.tracks_in.get_mut(&data.mid) else {
            return false;
        };
        if data.rid.is_some() && route::kind_of(track.source) != MediaKind::Video {
            return false;
        }
        let len = data.data.len();
        if data.is_keyframe() {
            track.asks.answered(data.rid);
        }
        if let Some(meter) = track.meters.get_mut(&data.rid) {
            meter.record(now, len);
            return true;
        }
        if track.meters.len() >= MAX_LAYERS {
            return false;
        }
        track.meters.insert(data.rid, Meter::new(now, len));
        true
    }

    /// The layers the client is sending on its section `mid` as of `now`,
    /// with their bitrates, lowest first.
    pub fn layers(&self, mid: Mid, now: Instant) -> Vec<(Option<Rid>, Rate)> {
        let Some(track) = self.tracks_in.get(&mid) else {
            return Vec::new();
        };
        let mut layers: Vec<(Option<Rid>, Rate)> = track
            .meters
            .iter()
            .filter_map(|(rid, m)| m.rate(now).map(|r| (*rid, r)))
            .collect();
        // By rate (payload, then wire), then by rid, so equal rates keep
        // one order.
        layers.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.0.as_deref().cmp(&b.0.as_deref()))
        });
        layers
    }

    /// The bitrate of the client's section `mid` as of `now`, all its
    /// layers together.
    pub fn rate(&self, mid: Mid, now: Instant) -> Rate {
        self.layers(mid, now).iter().map(|(_, r)| *r).sum()
    }

    /// Ask the client for a keyframe on layer `rid` of its section `mid`,
    /// at most once a second per layer; `force`d (a receiver asked, within
    /// its own limit, or a receiver is switched to the layer), once per
    /// layer for every receiver waiting on the same keyframe
    /// ([`super::keyframes`]).
    pub fn request_keyframe(
        &mut self,
        mid: Mid,
        rid: Option<Rid>,
        kind: KeyframeRequestKind,
        now: Instant,
        force: bool,
    ) {
        let Some(track) = self.tracks_in.get_mut(&mid) else {
            return;
        };
        if rid.is_some() && !track.meters.contains_key(&rid) {
            // Not a layer it sends (str0m would refuse it anyway).
            return;
        }
        if track.asks.ask(rid, kind, now, force) {
            self.send_keyframe_request(mid, rid, kind);
        }
    }

    /// Send the keyframe requests put off until `now`.
    pub(super) fn send_due_keyframe_requests(&mut self, now: Instant) {
        let due: Vec<(Mid, Option<Rid>, KeyframeRequestKind)> = self
            .tracks_in
            .iter_mut()
            .flat_map(|(mid, t)| t.asks.due(now).into_iter().map(|(r, k)| (*mid, r, k)))
            .collect();
        for (mid, rid, kind) in due {
            self.send_keyframe_request(mid, rid, kind);
        }
    }

    /// When the first keyframe request put off is due.
    pub(super) fn keyframe_deadline(&self) -> Option<Instant> {
        self.tracks_in
            .values()
            .filter_map(|t| t.asks.deadline())
            .min()
    }

    fn send_keyframe_request(&mut self, mid: Mid, rid: Option<Rid>, kind: KeyframeRequestKind) {
        if let Some(mut writer) = self.rtc.writer(mid)
            && let Err(e) = writer.request_keyframe(rid, kind)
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
    /// forwarded. A section that keeps its `mid` and source keeps its
    /// layers' measurements.
    pub(super) fn relabel(&mut self, labels: &[ofscp_core::wire::TrackLabel]) {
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
            let track = match self.tracks_in.remove(&mid) {
                Some(t) if t.source == label.source => t,
                _ => InTrack::new(label.source),
            };
            tracks.insert(mid, track);
        }
        self.tracks_in = tracks;
    }
}
