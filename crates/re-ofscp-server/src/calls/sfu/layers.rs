//! Which simulcast layer each receiver gets (§9.4; 0028, **Simulcast**
//! and *Egress*). Pure: the core measures, this decides.
//!
//! A sender may send its camera and screen as simulcast (RFC 8853 `rid`s)
//! and "the host chooses which layer to forward to whom" (§9.4). The host
//! forwards one layer per sender track to each receiver, choosing for each
//! receiver the set that fits the smaller of its media budget
//! ([`MEDIA_BUDGET_BPS`]) and its measured bandwidth (str0m's TWCC
//! estimate). Clients behind one public NAT share one bucket at the edge
//! that the host cannot see, so the estimate, not only the budget, decides.
//!
//! [`allocate`] degrades cleanly: higher layers go first, then video is
//! paused, cameras before screen shares. Audio is never dropped for video.
//! The layers' bitrates are measured ([`Meter`]), not taken from what a
//! sender declares, so a layer that stopped (a sender's encoder drops its
//! top layer on a weak uplink) is not chosen.

use std::time::{Duration, Instant};

/// The most media the host forwards to one receiver, in bits per second:
/// the platform caps a receiver at about 8 Mbps, and 6 leaves room for
/// RTCP, retransmissions and padding (0028, *Egress*, *Per receiver*).
pub const MEDIA_BUDGET_BPS: u64 = 6_000_000;

/// How long a [`Meter`] measures over.
const WINDOW: Duration = Duration::from_millis(1_000);
/// The shortest span a [`Meter`] reports a rate over before its first
/// window ends, so a first burst does not read as a huge rate.
const MIN_SPAN: Duration = Duration::from_millis(100);
/// A layer with no media for this long is no longer sent.
const STALE: Duration = Duration::from_millis(1_500);

/// The bitrate of one received stream (a track, or one layer of one).
#[derive(Debug, Clone)]
pub struct Meter {
    window_start: Instant,
    bytes: u64,
    /// The rate over the last full window, once one ended.
    rate: Option<u64>,
    last: Instant,
}

impl Meter {
    /// A meter whose first `bytes` arrived `now`.
    pub fn new(now: Instant, bytes: usize) -> Self {
        Self {
            window_start: now,
            bytes: bytes as u64,
            rate: None,
            last: now,
        }
    }

    /// `bytes` more arrived `now`.
    pub fn record(&mut self, now: Instant, bytes: usize) {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= WINDOW {
            self.rate = Some(bps(self.bytes, elapsed));
            self.window_start = now;
            self.bytes = 0;
        }
        self.bytes = self.bytes.saturating_add(bytes as u64);
        self.last = now;
    }

    /// The stream's bitrate as of `now`, in bits per second; `None` once
    /// it has been silent for a while (it is no longer sent).
    pub fn rate(&self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.last) > STALE {
            return None;
        }
        Some(self.rate.unwrap_or_else(|| {
            let span = now.saturating_duration_since(self.window_start);
            bps(self.bytes, span.max(MIN_SPAN))
        }))
    }
}

/// `bytes` over `span`, in bits per second.
fn bps(bytes: u64, span: Duration) -> u64 {
    let micros = span.as_micros().max(1);
    let bits = u128::from(bytes).saturating_mul(8_000_000);
    u64::try_from(bits / micros).unwrap_or(u64::MAX)
}

/// One video track forwarded to the receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Video {
    /// The bitrates of the layers the sender is sending, lowest first (one
    /// for a track not sent as simulcast; none while nothing arrives).
    pub layers: Vec<u64>,
    /// A screen share, kept over cameras when video has to be paused.
    pub screen: bool,
}

/// A receiver's choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    /// For each video track, in the order given: the index of the layer
    /// forwarded, or `None` for a paused track.
    pub layers: Vec<Option<usize>>,
    /// The media chosen, audio included, in bits per second.
    pub used: u64,
    /// What the cheapest further step up would bring `used` to, if there
    /// is one: what the estimate must reach for more video.
    pub next: Option<u64>,
    /// Every track at its top layer, audio included: the most the
    /// receiver could use.
    pub wanted: u64,
}

/// Choose, for a receiver with `available` bits per second, a layer for
/// each of `videos` beside `audio` bits per second of audio, which is
/// always forwarded.
///
/// First every track gets its lowest layer, screen shares before cameras,
/// each in the order given, while it fits; a track whose lowest layer does
/// not fit is paused. Then the tracks step up one layer at a time, in turn
/// and in the same order, while a step fits. So as `available` shrinks,
/// higher layers go first, then cameras are paused, then screen shares;
/// audio stays.
pub fn allocate(available: u64, audio: u64, videos: &[Video]) -> Allocation {
    let order: Vec<usize> = (0..videos.len())
        .filter(|i| videos[*i].screen)
        .chain((0..videos.len()).filter(|i| !videos[*i].screen))
        .collect();
    let mut layers: Vec<Option<usize>> = vec![None; videos.len()];
    let mut left = available.saturating_sub(audio);
    for &i in &order {
        if let Some(&lowest) = videos[i].layers.first()
            && lowest <= left
        {
            layers[i] = Some(0);
            left -= lowest;
        }
    }
    loop {
        let mut stepped = false;
        for &i in &order {
            if let Some(cost) = step_cost(&videos[i], layers[i])
                && layers[i].is_some()
                && cost <= left
            {
                layers[i] = layers[i].map(|l| l + 1);
                left -= cost;
                stepped = true;
            }
        }
        if !stepped {
            break;
        }
    }
    let used = audio.saturating_add(
        videos
            .iter()
            .zip(&layers)
            .filter_map(|(v, l)| l.and_then(|l| v.layers.get(l)))
            .sum(),
    );
    let next = videos
        .iter()
        .zip(&layers)
        .filter_map(|(v, l)| step_cost(v, *l))
        .min()
        .map(|cost| used.saturating_add(cost));
    let wanted = audio.saturating_add(videos.iter().filter_map(|v| v.layers.last()).sum());
    Allocation {
        layers,
        used,
        next,
        wanted,
    }
}

/// What moving `video` up from `chosen` costs: its lowest layer for a
/// paused track, the difference to the next layer otherwise; `None` at the
/// top, or with no layer at all.
fn step_cost(video: &Video, chosen: Option<usize>) -> Option<u64> {
    match chosen {
        None => video.layers.first().copied(),
        Some(l) => {
            let next = video.layers.get(l + 1)?;
            Some(next.saturating_sub(video.layers[l]))
        }
    }
}

#[cfg(test)]
#[path = "layers_tests.rs"]
mod tests;
