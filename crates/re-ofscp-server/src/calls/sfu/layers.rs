//! Which simulcast layer each receiver gets (§9.4; 0028, **Simulcast**
//! and *Egress*). Pure: the core measures, this decides.
//!
//! A sender may send its camera and screen as simulcast (RFC 8853 `rid`s)
//! and "the host chooses which layer to forward to whom" (§9.4). The host
//! forwards one layer per sender track to each receiver, choosing for each
//! receiver the set that fits both its media budget ([`MEDIA_BUDGET_BPS`])
//! and its measured bandwidth (str0m's TWCC estimate). Clients behind one
//! public NAT share one bucket at the edge that the host cannot see, so
//! the estimate, not only the budget, decides.
//!
//! [`allocate`] degrades cleanly: higher layers go first, then video is
//! paused (every video keeps its lowest layer, screen shares first, while
//! it fits). Audio is never dropped for video. The layers' bitrates are
//! measured ([`Meter`]), not taken from what a sender declares, so a layer
//! that stopped (a sender's encoder drops its top layer on a weak uplink)
//! is not chosen.
//!
//! Every rate is measured in two units ([`Rate`]), each compared only
//! with the limit counted the same way: its media payload with the
//! estimate, since str0m's TWCC estimate counts RTP payload bytes only;
//! and its cost on the wire, packet overhead included, with the media
//! budget and the receiver's share of the provider-wide egress budget,
//! which are about bytes on the wire.
//!
//! [`Ladder`] keeps a receiver's choice from flapping: it steps down once
//! the choice has not fitted for a moment (longer when it misses only
//! slightly), and up only once a bigger one has fitted with a margin for a
//! while.

use std::time::{Duration, Instant};

/// The most media the host forwards to one receiver, in bits per second
/// on the wire: the platform caps a receiver at about 8 Mbps, and 6
/// leaves room for RTCP, retransmissions and padding (0028, *Egress*,
/// *Per receiver*).
pub const MEDIA_BUDGET_BPS: u64 = 6_000_000;

/// What each RTP packet costs on the wire beyond its media payload, in
/// bytes: IPv4 (20) and UDP (8) headers, the RTP header (12), the header
/// extensions the host sends (transport-wide sequence number, `mid`,
/// `rid` and absolute send time, about 12) and the SRTP authentication
/// tag (10). Over IPv6 it is 20 more; this is the common case. A 100-byte
/// audio frame costs 160 on the wire, so at low rates leaving it out
/// would spend well past an egress budget. str0m's estimate leaves it out
/// too, so it is counted only against limits on the wire ([`Rate`]).
pub const PACKET_OVERHEAD_BYTES: usize = 60;

/// The most media one RTP packet carries, in bytes: str0m packetizes a
/// frame into datagrams of about 1150 bytes, the overhead included.
const PACKET_PAYLOAD_BYTES: usize = 1_090;

/// The bytes a received frame of `len` bytes of media costs on the wire,
/// forwarded: its media and each of its packets' overhead.
pub fn wire_bytes(len: usize) -> usize {
    len + len.div_ceil(PACKET_PAYLOAD_BYTES).max(1) * PACKET_OVERHEAD_BYTES
}

/// The most payload one blank padding packet carries: str0m's
/// `MAX_BLANK_PADDING_PAYLOAD_SIZE`.
const PADDING_PACKET_PAYLOAD_BYTES: u64 = 240;

/// The padding payload, in bits per second, that `wire` bits per second on
/// the wire buys at full-size padding packets: [`PADDING_PACKET_PAYLOAD_BYTES`]
/// of payload each, with [`PACKET_OVERHEAD_BYTES`] more on the wire. It is
/// the best case, not a bound: str0m cuts each 5 ms padding burst into
/// packets of 16 to 240 bytes and may resend smaller cached packets, whose
/// overhead is a larger share, so padding can cost somewhat more on the
/// wire than this allows. That excess falls within the budget's reserve
/// (0028 *Budget arithmetic*); without this conversion it would be at
/// least a quarter more.
pub fn padding_within(wire: u64) -> u64 {
    let packet = PADDING_PACKET_PAYLOAD_BYTES + PACKET_OVERHEAD_BYTES as u64;
    // u128: `wire` may be as large as a u64 budget allows.
    (u128::from(wire) * u128::from(PADDING_PACKET_PAYLOAD_BYTES) / u128::from(packet)) as u64
}

/// A bitrate, in bits per second, in the two units it is compared in.
/// Ordered by payload, then wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rate {
    /// The media payload alone: what str0m's TWCC estimate counts (it
    /// registers each packet's RTP payload size), and so its padding and
    /// probing targets too.
    pub payload: u64,
    /// On the wire, each packet's [`PACKET_OVERHEAD_BYTES`] included:
    /// what the media and egress budgets count.
    pub wire: u64,
}

impl Rate {
    /// Nothing.
    pub const ZERO: Self = Self {
        payload: 0,
        wire: 0,
    };

    /// Both units added.
    #[must_use]
    pub fn saturating_add(self, other: Self) -> Self {
        Self {
            payload: self.payload.saturating_add(other.payload),
            wire: self.wire.saturating_add(other.wire),
        }
    }

    /// Both units less `other`'s, at least nothing.
    #[must_use]
    pub fn saturating_sub(self, other: Self) -> Self {
        Self {
            payload: self.payload.saturating_sub(other.payload),
            wire: self.wire.saturating_sub(other.wire),
        }
    }

    /// Whether it fits `limits`: its payload the estimate, and its cost
    /// on the wire the wire budget.
    pub fn fits(self, limits: Limits) -> bool {
        self.payload <= limits.estimate && self.wire <= limits.wire
    }
}

impl std::iter::Sum for Rate {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, Self::saturating_add)
    }
}

/// What a receiver's media is chosen within, in bits per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Its bandwidth estimate: payload ([`Rate::payload`]).
    pub estimate: u64,
    /// Its media budget, or its share of the provider-wide egress budget
    /// where that is smaller: on the wire ([`Rate::wire`]).
    pub wire: u64,
}

impl Limits {
    /// These limits, the wire budget held to `cap` as well.
    #[must_use]
    pub fn capped(self, cap: u64) -> Self {
        Self {
            wire: self.wire.min(cap),
            ..self
        }
    }

    /// What is left of these limits once `used` is spent.
    #[must_use]
    fn less(self, used: Rate) -> Self {
        Self {
            estimate: self.estimate.saturating_sub(used.payload),
            wire: self.wire.saturating_sub(used.wire),
        }
    }

    /// These limits, each `percent` smaller relative to what fits it: a
    /// choice fitting these fits the originals with that margin.
    #[must_use]
    fn with_margin(self, percent: u64) -> Self {
        let shrink = |v: u64| {
            let shrunk = u128::from(v) * 100 / u128::from(100 + percent);
            u64::try_from(shrunk).unwrap_or(u64::MAX)
        };
        Self {
            estimate: shrink(self.estimate),
            wire: shrink(self.wire),
        }
    }

    /// Whether `used` exceeds either limit by more than `percent`.
    fn exceeded_by_more_than(self, used: Rate, percent: u64) -> bool {
        let over = |used: u64, limit: u64| {
            u128::from(used) * 100 > u128::from(limit) * u128::from(100 + percent)
        };
        over(used.payload, self.estimate) || over(used.wire, self.wire)
    }
}

/// How long a [`Meter`] measures over.
const WINDOW: Duration = Duration::from_millis(1_000);
/// The shortest span a [`Meter`] reports a rate over before its first
/// window ends, so a first burst does not read as a huge rate.
const MIN_SPAN: Duration = Duration::from_millis(100);
/// A layer with no media for this long is no longer sent.
const STALE: Duration = Duration::from_millis(1_500);

/// The bitrate of one received stream (a track, or one layer of one), as
/// forwarded: its payload, and on the wire ([`wire_bytes`]).
#[derive(Debug, Clone)]
pub struct Meter {
    window_start: Instant,
    /// The window's payload bytes so far.
    payload: u64,
    /// The window's bytes on the wire so far.
    wire: u64,
    /// The rate over the last full window, once one ended.
    rate: Option<Rate>,
    last: Instant,
}

impl Meter {
    /// A meter whose first frame, of `len` bytes of media, arrived `now`.
    pub fn new(now: Instant, len: usize) -> Self {
        Self {
            window_start: now,
            payload: len as u64,
            wire: wire_bytes(len) as u64,
            rate: None,
            last: now,
        }
    }

    /// A frame of `len` bytes of media arrived `now`.
    pub fn record(&mut self, now: Instant, len: usize) {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= WINDOW {
            self.rate = Some(self.over(elapsed));
            self.window_start = now;
            self.payload = 0;
            self.wire = 0;
        }
        self.payload = self.payload.saturating_add(len as u64);
        self.wire = self.wire.saturating_add(wire_bytes(len) as u64);
        self.last = now;
    }

    /// The stream's bitrate as of `now`; `None` once it has been silent
    /// for a while (it is no longer sent).
    pub fn rate(&self, now: Instant) -> Option<Rate> {
        if now.saturating_duration_since(self.last) > STALE {
            return None;
        }
        Some(self.rate.unwrap_or_else(|| {
            let span = now.saturating_duration_since(self.window_start);
            self.over(span.max(MIN_SPAN))
        }))
    }

    /// The window's bytes so far, over `span`.
    fn over(&self, span: Duration) -> Rate {
        Rate {
            payload: bps(self.payload, span),
            wire: bps(self.wire, span),
        }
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
    pub layers: Vec<Rate>,
    /// A screen share, given its lowest layer before cameras.
    pub screen: bool,
}

/// A receiver's choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    /// For each video track, in the order given: the index of the layer
    /// forwarded, or `None` for a paused track.
    pub layers: Vec<Option<usize>>,
    /// The media chosen, audio included.
    pub used: Rate,
    /// What the cheapest further step up would bring `used` to, if there
    /// is one: what the limits must reach for more video.
    pub next: Option<Rate>,
}

/// Choose, within `limits`, a layer for each of `videos` beside `audio`,
/// which is always forwarded. A set fits when its payload fits the
/// estimate and its cost on the wire fits the wire budget.
///
/// First every track gets its lowest layer, screen shares before cameras,
/// each in the order given, while it fits; a track whose lowest layer does
/// not fit is paused. Then the tracks step up one layer at a time, in turn
/// and in the same order, while a step fits. So as `limits` shrink, higher
/// layers go first, then video is paused, and audio stays. A camera is
/// paused before a screen share whose lowest layer costs no more than the
/// camera's; a dearer screen share that no longer fits is paused while a
/// camera that still does is kept.
pub fn allocate(limits: Limits, audio: Rate, videos: &[Video]) -> Allocation {
    let order: Vec<usize> = (0..videos.len())
        .filter(|i| videos[*i].screen)
        .chain((0..videos.len()).filter(|i| !videos[*i].screen))
        .collect();
    let mut layers: Vec<Option<usize>> = vec![None; videos.len()];
    let mut left = limits.less(audio);
    for &i in &order {
        if let Some(&lowest) = videos[i].layers.first()
            && lowest.fits(left)
        {
            layers[i] = Some(0);
            left = left.less(lowest);
        }
    }
    loop {
        let mut stepped = false;
        for &i in &order {
            if let Some(cost) = step_cost(&videos[i], layers[i])
                && layers[i].is_some()
                && cost.fits(left)
            {
                layers[i] = layers[i].map(|l| l + 1);
                left = left.less(cost);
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
    /// `layers` chosen for `videos` beside `audio`: what they use, and the
    /// next step.
    fn of(audio: Rate, videos: &[Video], layers: Vec<Option<usize>>) -> Self {
        let used = audio.saturating_add(
            videos
                .iter()
                .zip(&layers)
                .filter_map(|(v, l)| l.and_then(|l| v.layers.get(l)).copied())
                .sum(),
        );
        let next = videos
            .iter()
            .zip(&layers)
            .filter_map(|(v, l)| step_cost(v, *l))
            .min()
            .map(|cost| used.saturating_add(cost));
        Self { layers, used, next }
    }
}

/// What a receiver's layers are chosen within, before any share of the
/// provider-wide budget: its bandwidth `estimate` (payload), or the
/// `initial` estimate until str0m gives one, so that a receiver starts on
/// low layers whenever its first estimate comes; and its media `budget`
/// (on the wire).
pub fn limits(estimate: Option<u64>, initial: u64, budget: u64) -> Limits {
    Limits {
        estimate: estimate.unwrap_or(initial),
        wire: budget,
    }
}

/// How much more than a bigger choice uses each limit must be before
/// [`Ladder`] steps up to it, in percent.
pub const STEP_UP_MARGIN_PERCENT: u64 = 15;

/// How long a bigger choice must have fitted, with the margin, before
/// [`Ladder`] steps up to it.
pub const STEP_UP_HOLD: Duration = Duration::from_millis(1_500);

/// How far the current choice may exceed a limit, in percent, and still
/// count as a slight shortfall, held for [`STEP_DOWN_SLIGHT_HOLD`] before
/// [`Ladder`] steps down; beyond it the step down waits only for
/// [`STEP_DOWN_HOLD`]. One delay-based decrease puts str0m's estimate at
/// 0.85 times the rate acknowledged (what the choice uses, padding
/// included, in payload), which the choice then exceeds by about 18 %:
/// within this margin.
pub const STEP_DOWN_MARGIN_PERCENT: u64 = 20;

/// How long the current choice must have exceeded a limit by more than
/// [`STEP_DOWN_MARGIN_PERCENT`] before [`Ladder`] steps down: seen at two
/// choices (`core::CHOOSE_INTERVAL` apart), so one low sample of the
/// estimate does not cost a switch, while a collapse (clients behind one
/// NAT filling its bucket) still steps down within a second.
pub const STEP_DOWN_HOLD: Duration = Duration::from_millis(500);

/// How long the current choice must have exceeded a limit, by at most
/// [`STEP_DOWN_MARGIN_PERCENT`], before [`Ladder`] steps down: longer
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
/// [`STEP_UP_MARGIN_PERCENT`] under the limits, once a bigger choice has
/// fitted so for [`STEP_UP_HOLD`].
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
    /// Choose as of `now`, within `limits`, a layer for each of `videos`
    /// beside `audio` ([`allocate`]), the receiver now being forwarded
    /// `current` (the layer of each video, `None` where paused). `current`
    /// is `None` when it is not known for every video: a track new to the
    /// receiver, or a layer its sender no longer sends; the choice is then
    /// made afresh.
    pub fn choose(
        &mut self,
        now: Instant,
        limits: Limits,
        audio: Rate,
        videos: &[Video],
        current: Option<Vec<Option<usize>>>,
    ) -> Allocation {
        let fitting = allocate(limits, audio, videos);
        let Some(current) = current.filter(|c| c.len() == videos.len()) else {
            *self = Self::default();
            return fitting;
        };
        let kept = Allocation::of(audio, videos, current);
        if !kept.used.fits(limits) {
            self.up_since = None;
            return if self.step_down(now, limits, kept.used) {
                fitting
            } else {
                kept
            };
        }
        self.short_since = None;
        self.far_short_since = None;
        let bigger = allocate(limits.with_margin(STEP_UP_MARGIN_PERCENT), audio, videos);
        if bigger.used.payload <= kept.used.payload && bigger.used.wire <= kept.used.wire {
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

    /// Whether to step down now, the current choice using `used`, beyond
    /// `limits`: once it has missed for the hold its shortfall calls for.
    fn step_down(&mut self, now: Instant, limits: Limits, used: Rate) -> bool {
        let short = *self.short_since.get_or_insert(now);
        let far_short = if limits.exceeded_by_more_than(used, STEP_DOWN_MARGIN_PERCENT) {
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
fn step_cost(video: &Video, chosen: Option<usize>) -> Option<Rate> {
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
