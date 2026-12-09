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
//! top layer on a weak uplink) is not chosen. They are measured as they
//! go on the wire, packet overhead included, since that is what the
//! estimate measures.
//!
//! [`Ladder`] keeps a receiver's choice from flapping: it steps down once
//! the choice has not fitted for a moment (longer when it misses only
//! slightly), and up only once a bigger one has fitted with a margin for a
//! while.

use std::time::{Duration, Instant};

/// The most media the host forwards to one receiver, in bits per second:
/// the platform caps a receiver at about 8 Mbps, and 6 leaves room for
/// RTCP, retransmissions and padding (0028, *Egress*, *Per receiver*).
pub const MEDIA_BUDGET_BPS: u64 = 6_000_000;

/// What each RTP packet costs on the wire beyond its media payload, in
/// bytes: IPv4 (20) and UDP (8) headers, the RTP header (12), the header
/// extensions the host sends (transport-wide sequence number, `mid`,
/// `rid` and absolute send time, about 12) and the SRTP authentication
/// tag (10). Over IPv6 it is 20 more; this is the common case. A 100-byte
/// audio frame costs 160 on the wire, so at low rates leaving it out
/// would allocate well past the estimate.
pub const PACKET_OVERHEAD_BYTES: usize = 60;

/// The most media one RTP packet carries, in bytes: str0m packetizes a
/// frame into datagrams of about 1150 bytes, the overhead included.
const PACKET_PAYLOAD_BYTES: usize = 1_090;

/// The bytes a received frame of `len` bytes of media costs on the wire,
/// forwarded: its media and each of its packets' overhead.
pub fn wire_bytes(len: usize) -> usize {
    len + len.div_ceil(PACKET_PAYLOAD_BYTES).max(1) * PACKET_OVERHEAD_BYTES
}

/// How long a [`Meter`] measures over.
const WINDOW: Duration = Duration::from_millis(1_000);
/// The shortest span a [`Meter`] reports a rate over before its first
/// window ends, so a first burst does not read as a huge rate.
const MIN_SPAN: Duration = Duration::from_millis(100);
/// A layer with no media for this long is no longer sent.
const STALE: Duration = Duration::from_millis(1_500);

/// The bitrate of one received stream (a track, or one layer of one), as
/// forwarded on the wire ([`wire_bytes`]).
#[derive(Debug, Clone)]
pub struct Meter {
    window_start: Instant,
    bytes: u64,
    /// The rate over the last full window, once one ended.
    rate: Option<u64>,
    last: Instant,
}

impl Meter {
    /// A meter whose first frame, of `len` bytes of media, arrived `now`.
    pub fn new(now: Instant, len: usize) -> Self {
        Self {
            window_start: now,
            bytes: wire_bytes(len) as u64,
            rate: None,
            last: now,
        }
    }

    /// A frame of `len` bytes of media arrived `now`.
    pub fn record(&mut self, now: Instant, len: usize) {
        let bytes = wire_bytes(len);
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
    Allocation::of(audio, videos, layers)
}

impl Allocation {
    /// `layers` chosen for `videos` beside `audio`: what they use, the
    /// next step, and what all could use.
    fn of(audio: u64, videos: &[Video], layers: Vec<Option<usize>>) -> Self {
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
        Self {
            layers,
            used,
            next,
            wanted,
        }
    }
}

/// What a receiver's layers are chosen within, in bits per second: the
/// smaller of its media `budget` and its bandwidth `estimate`, or of the
/// budget and the `initial` estimate until str0m gives one, so that a
/// receiver starts on low layers whenever its first estimate comes.
pub fn available(estimate: Option<u64>, initial: u64, budget: u64) -> u64 {
    estimate.unwrap_or(initial).min(budget)
}

/// How much more than a bigger choice uses the estimate must be before
/// [`Ladder`] steps up to it, in percent.
pub const STEP_UP_MARGIN_PERCENT: u64 = 15;

/// How long a bigger choice must have fitted, with the margin, before
/// [`Ladder`] steps up to it.
pub const STEP_UP_HOLD: Duration = Duration::from_millis(1_500);

/// How far the current choice may exceed the estimate, in percent, and
/// still count as a slight shortfall, held for [`STEP_DOWN_SLIGHT_HOLD`]
/// before [`Ladder`] steps down; beyond it the step down waits only for
/// [`STEP_DOWN_HOLD`]. One delay-based decrease puts str0m's estimate at
/// 0.85 times the rate acknowledged (what the choice uses, padding
/// included), which the choice then exceeds by about 18 %: within this
/// margin.
pub const STEP_DOWN_MARGIN_PERCENT: u64 = 20;

/// How long the current choice must have exceeded the estimate by more
/// than [`STEP_DOWN_MARGIN_PERCENT`] before [`Ladder`] steps down: seen at
/// two choices (`core::CHOOSE_INTERVAL` apart), so one low sample of the
/// estimate does not cost a switch, while a collapse (clients behind one
/// NAT filling its bucket) still steps down within a second.
pub const STEP_DOWN_HOLD: Duration = Duration::from_millis(500);

/// How long the current choice must have exceeded the estimate, by at
/// most [`STEP_DOWN_MARGIN_PERCENT`], before [`Ladder`] steps down: longer
/// than str0m's estimate takes to climb back after one delay-based
/// decrease.
pub const STEP_DOWN_SLIGHT_HOLD: Duration = Duration::from_millis(2_000);

/// One receiver's choices over time, with hysteresis (0028, **Simulcast**,
/// *Hysteresis*). An estimate hovering at the boundary between two
/// choices would otherwise switch layers at every choice, each switch
/// costing a keyframe; and the estimate dips below what a link carries
/// after every overuse it detects.
///
/// The current choice is kept while it fits. When it no longer fits, the
/// receiver steps down to the most that fits, once the choice has not
/// fitted at every choice for [`STEP_DOWN_HOLD`], or for
/// [`STEP_DOWN_SLIGHT_HOLD`] while it misses by at most
/// [`STEP_DOWN_MARGIN_PERCENT`]. It steps up only to a choice that fits
/// [`STEP_UP_MARGIN_PERCENT`] under the estimate, once a bigger choice
/// has fitted so for [`STEP_UP_HOLD`].
#[derive(Debug, Default, Clone)]
pub struct Ladder {
    /// Since when a bigger choice has fitted with the margin.
    up_since: Option<Instant>,
    /// Since when the current choice has not fitted.
    short_since: Option<Instant>,
    /// Since when it has not fitted by more than the down margin.
    far_short_since: Option<Instant>,
}

impl Ladder {
    /// Choose as of `now`, for `available` bits per second, a layer for
    /// each of `videos` beside `audio` ([`allocate`]), the receiver now
    /// being forwarded `current` (the layer of each video, `None` where
    /// paused). `current` is `None` when it is not known for every video:
    /// a track new to the receiver, or a layer its sender no longer
    /// sends; the choice is then made afresh.
    pub fn choose(
        &mut self,
        now: Instant,
        available: u64,
        audio: u64,
        videos: &[Video],
        current: Option<Vec<Option<usize>>>,
    ) -> Allocation {
        let fitting = allocate(available, audio, videos);
        let Some(current) = current.filter(|c| c.len() == videos.len()) else {
            *self = Self::default();
            return fitting;
        };
        let kept = Allocation::of(audio, videos, current);
        if kept.used > available {
            self.up_since = None;
            return if self.step_down(now, available, kept.used) {
                fitting
            } else {
                kept
            };
        }
        self.short_since = None;
        self.far_short_since = None;
        let cautious = available.saturating_mul(100) / (100 + STEP_UP_MARGIN_PERCENT);
        let bigger = allocate(cautious, audio, videos);
        if bigger.used <= kept.used {
            self.up_since = None;
            return kept;
        }
        let since = *self.up_since.get_or_insert(now);
        if now.saturating_duration_since(since) < STEP_UP_HOLD {
            return kept;
        }
        self.up_since = None;
        bigger
    }

    /// Whether to step down now, the current choice using `used` bits
    /// per second beyond the `available`: once it has missed for the
    /// hold its shortfall calls for.
    fn step_down(&mut self, now: Instant, available: u64, used: u64) -> bool {
        let short = *self.short_since.get_or_insert(now);
        let far =
            used.saturating_mul(100) > available.saturating_mul(100 + STEP_DOWN_MARGIN_PERCENT);
        let far_short = if far {
            Some(*self.far_short_since.get_or_insert(now))
        } else {
            self.far_short_since = None;
            None
        };
        let held = |since: Instant, hold: Duration| now.saturating_duration_since(since) >= hold;
        if held(short, STEP_DOWN_SLIGHT_HOLD) || far_short.is_some_and(|f| held(f, STEP_DOWN_HOLD))
        {
            self.short_since = None;
            self.far_short_since = None;
            return true;
        }
        false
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
