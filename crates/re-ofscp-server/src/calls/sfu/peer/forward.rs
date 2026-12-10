//! What a [`Peer`]'s client is forwarded (§9.4; 0028, **Simulcast**):
//! one layer of each other sender's video track, switched only at a
//! keyframe, and the host's measure of the bandwidth to it.
//!
//! The layer each section carries is chosen by the core
//! ([`crate::calls::sfu::layers::allocate`]) and set here with
//! [`Peer::pick`]. The section keeps carrying the layer it had until a
//! keyframe of the chosen one arrives, so the client's decoder never gets
//! a frame it cannot decode; the switch asks the sender for that keyframe
//! (PLI), at most once per [`KEYFRAME_INTERVAL`] while its target stays
//! the same (a new target is asked for at once), and a keyframe the
//! client asks for while a switch waits is asked of the layer switched
//! to, so the client's own requests never hold a switch back. The layers of one
//! track have their own RTP clocks, so the section's media time is
//! rebased at each switch to run on from the last frame written.

use std::time::Instant;

use str0m::bwe::{Bitrate, BweKind};
use str0m::media::{MediaData, MediaKind, MediaTime, Mid, Rid};

use super::keyframes::KEYFRAME_INTERVAL;
use super::negotiation::OutState;
use super::{Peer, TrackKey};
use crate::calls::sfu::route;
use ofscp_core::wire::TrackSource;

/// Which layer of its sender's track a forwarded video section carries.
#[derive(Debug, Default)]
pub(super) struct Pick {
    /// Whether the core has chosen for it yet.
    chosen: bool,
    /// The layer chosen (`Some(None)`: the track's one stream, not sent
    /// as simulcast); `None`: paused.
    target: Option<Option<Rid>>,
    /// The layer being forwarded: the target, once a keyframe of it came.
    current: Option<Option<Rid>>,
    /// When a keyframe of the target was last asked for, while it
    /// differed from the current layer.
    switch_requested: Option<Instant>,
    /// Added to a received frame's RTP time to make the section's.
    offset: i128,
    /// The section's last frame: its RTP time, clock rate, and arrival.
    last: Option<(u64, u32, Instant)>,
}

impl Pick {
    /// Carry layer `target` from its next keyframe, or pause (`None`); see
    /// [`Peer::pick`]. A new target is asked for at once: a request made
    /// for an earlier one does not hold it back (the sender's own limit,
    /// [`super::keyframes`], still bounds what it is asked).
    fn retarget(&mut self, target: Option<Option<Rid>>, now: Instant) -> Option<Option<Rid>> {
        self.chosen = true;
        if self.target != target {
            self.switch_requested = None;
        }
        self.target = target;
        let Some(layer) = target else {
            self.current = None;
            return None;
        };
        if self.current == target
            || self
                .switch_requested
                .is_some_and(|t| now.saturating_duration_since(t) < KEYFRAME_INTERVAL)
        {
            return None;
        }
        self.switch_requested = Some(now);
        Some(layer)
    }

    /// Start forwarding `data`'s layer, `data` being a keyframe of it:
    /// the section's time runs on from its last frame by the time that
    /// passed since.
    fn switch(&mut self, data: &MediaData) {
        self.current = Some(data.rid);
        let hz = data.time.denom();
        self.offset = match self.last {
            Some((out, last_hz, at)) if last_hz == hz => {
                let micros = data.network_time.saturating_duration_since(at).as_micros();
                let gap =
                    i128::try_from(micros).unwrap_or(i128::MAX / 2) * i128::from(hz) / 1_000_000;
                i128::from(out) + gap.max(1) - i128::from(data.time.numer())
            }
            _ => 0,
        };
    }

    /// The section's RTP time for `data`.
    fn time(&mut self, data: &MediaData) -> MediaTime {
        let out = i128::from(data.time.numer()) + self.offset;
        let out = u64::try_from(out.max(0)).unwrap_or(u64::MAX);
        self.last = Some((out, data.time.denom(), data.network_time));
        MediaTime::new(out, data.time.frequency())
    }
}

/// What became of a frame offered to a receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forwarded {
    /// Written on its section.
    Written,
    /// Not for this receiver now: no section open for it, another layer,
    /// paused, or waiting for a keyframe.
    Dropped,
    /// Its section's layer has not been chosen yet: choose soon.
    Unchosen,
}

impl Peer {
    /// Offer `data`, from `key`'s sender, to this client: written on the
    /// section forwarding `key` if there is one, its audio always, its
    /// video if it is the layer chosen (switching to that layer at a
    /// keyframe).
    pub fn forward(&mut self, key: &TrackKey, data: &MediaData) -> Forwarded {
        let Some((track, mid)) = self.tracks_out.iter_mut().find_map(|t| match t.state {
            OutState::Open(m) | OutState::ToStop(m) if &t.from == key => Some((t, m)),
            _ => None,
        }) else {
            return Forwarded::Dropped;
        };
        if route::kind_of(track.source) == MediaKind::Audio {
            self.write(mid, data, data.time);
            return Forwarded::Written;
        }
        let pick = &mut track.pick;
        if !pick.chosen {
            return Forwarded::Unchosen;
        }
        if pick.current != Some(data.rid) {
            if pick.target != Some(data.rid) || !data.is_keyframe() {
                return Forwarded::Dropped;
            }
            pick.switch(data);
        }
        let time = pick.time(data);
        self.write(mid, data, time);
        Forwarded::Written
    }

    /// The sections forwarded to this client now, with whose track each
    /// carries.
    pub fn forwarded(&self) -> impl Iterator<Item = (&TrackKey, TrackSource)> {
        self.tracks_out.iter().filter_map(|t| match t.state {
            OutState::Open(_) | OutState::ToStop(_) => Some((&t.from, t.source)),
            _ => None,
        })
    }

    /// The layer of `key`'s track chosen for this client, once one was
    /// (`Some(None)`: paused; `Some(Some(None))`: the track's one stream).
    pub fn picked(&self, key: &TrackKey) -> Option<Option<Option<Rid>>> {
        self.tracks_out
            .iter()
            .find(|t| &t.from == key && matches!(t.state, OutState::Open(_) | OutState::ToStop(_)))
            .filter(|t| t.pick.chosen)
            .map(|t| t.pick.target)
    }

    /// Forward layer `target` of `key`'s track to this client from its
    /// next keyframe (`Some(None)`: the track's one stream), or pause it
    /// (`None`). The layer to ask the sender a keyframe of, if the client
    /// now waits for one and none was asked for the switch to that layer
    /// within [`KEYFRAME_INTERVAL`]; otherwise the next choice asks again.
    pub fn pick(
        &mut self,
        key: &TrackKey,
        target: Option<Option<Rid>>,
        now: Instant,
    ) -> Option<Option<Rid>> {
        let track = self.tracks_out.iter_mut().find(|t| {
            &t.from == key && matches!(t.state, OutState::Open(_) | OutState::ToStop(_))
        })?;
        track.pick.retarget(target, now)
    }

    /// The client asked for a keyframe on the forwarded section `mid`:
    /// whose track, and which layer of it, to ask, unless this client
    /// already had one passed on for the section within
    /// [`KEYFRAME_INTERVAL`] (a receiver cannot make a sender produce
    /// keyframe after keyframe), or the section's video is paused. While
    /// the section waits to switch layers, the keyframe is asked of the
    /// layer switched to: the client gets its keyframe at the switch, and
    /// its request does not delay the switch's.
    pub fn keyframe_wanted(&mut self, mid: Mid, now: Instant) -> Option<(TrackKey, Option<Rid>)> {
        let track = self
            .tracks_out
            .iter_mut()
            .find(|t| t.state.sending_mid() == Some(mid))?;
        let video = route::kind_of(track.source) == MediaKind::Video;
        // The target is the layer forwarded, or the one switched to.
        let layer = if video { track.pick.target? } else { None };
        if track
            .last_keyframe_request
            .is_some_and(|t| now.saturating_duration_since(t) < KEYFRAME_INTERVAL)
        {
            return None;
        }
        track.last_keyframe_request = Some(now);
        if video && track.pick.current != track.pick.target {
            track.pick.switch_requested = Some(now);
        }
        Some((track.from.clone(), layer))
    }

    /// The bandwidth to the client as str0m's TWCC estimate last gave it,
    /// in bits per second of RTP payload (str0m counts no headers);
    /// `None` before it gave one (no TWCC feedback).
    pub fn estimate(&self) -> Option<u64> {
        self.estimate
    }

    /// Note a bandwidth estimate of the connection's.
    pub(super) fn estimated(&mut self, kind: &BweKind) {
        if let BweKind::Twcc { estimate, .. } = kind {
            self.estimate = Some(estimate.as_u64());
        }
    }

    /// Tell the estimator what the client is sent (`minimum`, padded up
    /// to the next step's rate) and what it could use (`desired`, probed
    /// for), in bits per second of payload, as the estimate they are
    /// capped by.
    pub fn set_bitrate(&mut self, minimum: u64, desired: u64) {
        if self.bitrate == Some((minimum, desired)) {
            return;
        }
        self.bitrate = Some((minimum, desired));
        self.rtc
            .bwe()
            .set_bitrate(Bitrate::bps(minimum), Bitrate::bps(desired));
    }

    /// Write `data`, from another participant, on the forwarded section
    /// `mid` at RTP time `time`. Media the section cannot carry is
    /// dropped.
    fn write(&mut self, mid: Mid, data: &MediaData, time: MediaTime) {
        let Some(writer) = self.rtc.writer(mid) else {
            return;
        };
        let Some(pt) = writer.match_params(data.params) else {
            return;
        };
        if let Err(e) = writer.write(pt, data.network_time, time, data.data.clone()) {
            tracing::debug!(error = %e, "forwarding to an sfu peer failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn rid(name: &str) -> Option<Option<Rid>> {
        Some(Some(Rid::from(name)))
    }

    /// A switch asks for its keyframe once per interval, and a section
    /// already carrying its target, or paused, asks nothing.
    #[test]
    fn a_switch_asks_once_per_interval() {
        let t0 = Instant::now();
        let mut pick = Pick::default();
        assert_eq!(pick.retarget(rid("h"), t0), rid("h"));
        assert_eq!(pick.retarget(rid("h"), t0 + KEYFRAME_INTERVAL / 2), None);
        assert_eq!(pick.retarget(rid("h"), t0 + KEYFRAME_INTERVAL), rid("h"));
        pick.current = rid("h");
        assert_eq!(pick.retarget(rid("h"), t0 + 3 * KEYFRAME_INTERVAL), None);
        assert_eq!(pick.retarget(None, t0 + 4 * KEYFRAME_INTERVAL), None);
    }

    /// A target that changes while a switch waits is asked for at once,
    /// not held back by the request made for the earlier one.
    #[test]
    fn a_new_target_is_asked_for_at_once() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut pick = Pick {
            current: rid("h"),
            ..Pick::default()
        };
        assert_eq!(pick.retarget(rid("m"), at(0)), rid("m"));
        assert_eq!(pick.retarget(rid("m"), at(100)), None);
        assert_eq!(pick.retarget(rid("l"), at(500)), rid("l"));
        assert_eq!(pick.retarget(rid("l"), at(600)), None);
        // Back to one asked for before: a new target again.
        assert_eq!(pick.retarget(rid("m"), at(700)), rid("m"));
        // Paused, then resumed: asked for at once.
        assert_eq!(pick.retarget(None, at(800)), None);
        assert_eq!(pick.retarget(rid("m"), at(900)), rid("m"));
    }
}
