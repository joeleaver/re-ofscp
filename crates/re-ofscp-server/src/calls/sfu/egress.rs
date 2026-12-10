//! The provider-wide egress budget (0028, *Egress*, *Provider-wide*).
//! Pure: the core measures, the shared [`super::capacity::Capacity`]
//! admits, this decides.
//!
//! The operator configures how much the forwarding unit may send in all
//! (`CALLS_SFU_EGRESS_BPS`, bytes per second). Media gets
//! [`MEDIA_SHARE_PERCENT`] of it, as a receiver's media gets 6 of its
//! 8 Mbit/s: the rest is room for RTCP, retransmissions and padding.
//!
//! * **Layers degrade first.** Each receiver has a *floor* (its audio and
//!   the lowest layer of each video track it is forwarded) and a *demand*
//!   (what it would take within its own budget and estimate). When the
//!   demands do not fit, [`caps`] gives every receiver its floor and
//!   shares what is left fairly (max-min) among what they want beyond
//!   it, so upper layers go first, everywhere at once. Only when even the
//!   floors do not fit are the floors themselves shared fairly, which
//!   pauses video (audio is always kept by the layer choice).
//! * **Then joins are refused.** A new receiver is admitted while the
//!   floors, and the reservations of receivers admitted but not yet
//!   measured, leave room for its own floor ([`admits`]).

use std::collections::HashMap;
use std::hash::Hash;

/// The share of the configured egress budget that media may use, in
/// percent: as a receiver's media budget is 6 of its 8 Mbit/s (0028,
/// *Egress*, *Per receiver*).
pub const MEDIA_SHARE_PERCENT: u64 = 75;

/// The least a new receiver is assumed to need, in bits per second, when
/// nothing in its call is measured yet: one Opus voice stream on the wire
/// (about 32 kbit/s of media and 50 packets a second of
/// [`super::layers::PACKET_OVERHEAD_BYTES`], rounded up).
pub const MIN_RECEIVER_FLOOR_BPS: u64 = 64_000;

/// What media may use of a budget of `bytes_per_sec`, in bits per second.
pub fn media_budget_bps(bytes_per_sec: u64) -> u64 {
    let bits = u128::from(bytes_per_sec) * 8 * u128::from(MEDIA_SHARE_PERCENT) / 100;
    u64::try_from(bits).unwrap_or(u64::MAX)
}

/// One receiver's need, in bits per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Want {
    /// Its audio and each video track's lowest layer, within its own
    /// limits: below this, video is paused.
    pub floor: u64,
    /// What it would take within its own limits (budget and estimate):
    /// at least `floor`.
    pub demand: u64,
}

/// Each receiver's cap within `budget`, in the order of `wants`: `None`
/// when everything wanted fits (no receiver is held back). Otherwise every
/// receiver gets its floor and a max-min fair share of what is left; when
/// even the floors do not fit, a max-min fair share of the floors.
pub fn caps(wants: &[Want], budget: u64) -> Vec<Option<u64>> {
    let demand: u64 = wants.iter().map(|w| w.demand).fold(0, u64::saturating_add);
    if demand <= budget {
        return vec![None; wants.len()];
    }
    let floors: Vec<u64> = wants.iter().map(|w| w.floor.min(w.demand)).collect();
    let floor_total: u64 = floors.iter().copied().fold(0, u64::saturating_add);
    if floor_total > budget {
        let c = level(&floors, budget);
        return floors.iter().map(|f| Some((*f).min(c))).collect();
    }
    let extras: Vec<u64> = wants
        .iter()
        .zip(&floors)
        .map(|(w, f)| w.demand.saturating_sub(*f))
        .collect();
    let c = level(&extras, budget - floor_total);
    floors
        .iter()
        .zip(&extras)
        .map(|(f, e)| Some(f.saturating_add((*e).min(c))))
        .collect()
}

/// The largest level `c` with `Σ min(vᵢ, c) ≤ total` (water-filling), for
/// `values` whose sum exceeds `total`; `u64::MAX` when they all fit.
pub fn level(values: &[u64], total: u64) -> u64 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mut left = total;
    let mut remaining = sorted.len() as u64;
    for v in sorted {
        // Every value from here on is at least `v`: can they all have it?
        if v.saturating_mul(remaining) > left {
            return left / remaining;
        }
        left -= v;
        remaining -= 1;
    }
    u64::MAX
}

/// The egress committed to receivers, in bits per second: each measured
/// receiver's floor, or its reservation while that is larger (it was
/// admitted on it and its media may not have arrived yet), and the
/// reservations of receivers not measured yet.
pub fn committed<K: Eq + Hash>(measured: &HashMap<K, u64>, reserved: &HashMap<K, u64>) -> u64 {
    let measured_total = measured
        .iter()
        .map(|(k, floor)| (*floor).max(reserved.get(k).copied().unwrap_or(0)))
        .fold(0, u64::saturating_add);
    let unmeasured = reserved
        .iter()
        .filter(|(k, _)| !measured.contains_key(*k))
        .map(|(_, r)| *r)
        .fold(0, u64::saturating_add);
    measured_total.saturating_add(unmeasured)
}

/// Whether a receiver needing `floor` fits beside `committed`, within
/// `budget` (0028, *Provider-wide*: "even audio plus the lowest layers
/// won't fit another receiver" refuses it).
pub fn admits(committed: u64, floor: u64, budget: u64) -> bool {
    committed.saturating_add(floor) <= budget
}

#[cfg(test)]
#[path = "egress_tests.rs"]
mod tests;
