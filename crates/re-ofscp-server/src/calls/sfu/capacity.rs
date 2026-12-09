//! What the forwarding unit can still take on (0028, *Egress*): the
//! provider-wide egress budget and the monthly ceiling, shared between
//! the media loop, which measures, and the hub, which admits joins.
//!
//! * The loop reports every datagram it sends ([`Capacity::sent`]: one
//!   atomic add) and, after each choice of layers, each receiver's floor
//!   and what a new receiver of each call would need
//!   ([`Capacity::publish`]).
//! * The hub asks [`Capacity::admit`] as the last check of a join that
//!   adds a receiver to an `sfu` call, after every check §9.3 orders. A
//!   refusal changes nothing; an admission reserves the joiner's floor
//!   until its own is measured, so joins in a burst cannot all be
//!   admitted on the same room.
//! * The month's meter is persisted by `calls::meter`, and restored from
//!   it at startup; until then no new `sfu` join is admitted, so a
//!   restart can never reset the month to zero.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::SessionId;

use super::egress::{self, MIN_RECEIVER_FLOOR_BPS};
use super::month::{Month, MonthMeter};
use crate::calls::config::SfuConfig;
use crate::signing::Clock;

/// How long an admitted joiner's reservation holds while its own floor
/// is not measured above it: time to connect, negotiate and receive its
/// first media.
pub const RESERVATION_TTL: Duration = Duration::from_secs(15);

/// What each datagram costs on the wire beyond its payload, in bytes: the
/// IPv4 and UDP headers. The platform's quota counts packets on the
/// wire; over IPv6 it is 20 more, and the public address is IPv4 (0028,
/// *Infrastructure*).
pub const DATAGRAM_OVERHEAD_BYTES: u64 = 28;

/// The forwarding unit's load, as the media loop last measured it, in
/// bits per second.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Load {
    /// Each receiver's floor: its audio and its video tracks' lowest
    /// layers, within its own limits ([`egress::Want::floor`]).
    pub receivers: HashMap<SessionId, u64>,
    /// For each call, the floor a new receiver in it would have: every
    /// track forwarded in the call, at its lowest layer.
    pub calls: HashMap<LocalId, u64>,
}

/// Why a new `sfu` receiver was refused (all `service_unavailable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The month's meter is not restored yet (the database has not
    /// answered since startup).
    Starting,
    /// Even audio and the lowest layers would not fit another receiver
    /// within the provider-wide budget.
    Egress,
    /// The month's egress has reached the ceiling.
    MonthlyCeiling {
        /// Seconds until the next UTC month starts.
        retry_after_secs: u64,
    },
}

#[derive(Debug)]
struct Inner {
    load: Load,
    /// Floors reserved for admitted joiners, until when.
    reserved: HashMap<SessionId, (u64, Instant)>,
    meter: MonthMeter,
    restored: bool,
}

/// The budget, the ceiling and the measurements they are held against.
pub struct Capacity {
    /// What media may use in all, in bits per second.
    media_budget: u64,
    /// The monthly ceiling, in bytes.
    monthly_bytes: u64,
    clock: Arc<dyn Clock>,
    /// Bytes sent and not yet folded into the meter.
    unmetered: AtomicU64,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for Capacity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Capacity")
            .field("media_budget", &self.media_budget)
            .field("monthly_bytes", &self.monthly_bytes)
            .finish_non_exhaustive()
    }
}

impl Capacity {
    /// The budget and ceiling `config` sets, with the month read from
    /// `clock`.
    pub fn new(config: &SfuConfig, clock: Arc<dyn Clock>) -> Self {
        let month = Month::of(clock.now());
        Self {
            media_budget: egress::media_budget_bps(config.egress_bytes_per_sec),
            monthly_bytes: config.monthly_bytes,
            clock,
            unmetered: AtomicU64::new(0),
            inner: Mutex::new(Inner {
                load: Load::default(),
                reserved: HashMap::new(),
                meter: MonthMeter::new(month),
                restored: false,
            }),
        }
    }

    /// What media may use in all, in bits per second.
    pub fn media_budget(&self) -> u64 {
        self.media_budget
    }

    /// A datagram of `payload` bytes was sent.
    pub fn sent(&self, payload: usize) {
        let bytes = u64::try_from(payload)
            .unwrap_or(u64::MAX)
            .saturating_add(DATAGRAM_OVERHEAD_BYTES);
        self.unmetered.fetch_add(bytes, Ordering::Relaxed);
    }

    /// The media loop's latest measurement.
    pub fn publish(&self, load: Load) {
        let mut inner = self.lock();
        self.fold(&mut inner);
        inner.load = load;
    }

    /// Admit a new receiver, `session` in `call`, as of `now`, or say why
    /// not. Admitted, its floor is reserved until it is measured above it
    /// or [`RESERVATION_TTL`] passes.
    pub fn admit(&self, call: &LocalId, session: &SessionId, now: Instant) -> Result<(), Refusal> {
        let mut inner = self.lock();
        let month = self.fold(&mut inner);
        if !inner.restored {
            return Err(Refusal::Starting);
        }
        if inner.meter.reached(month, self.monthly_bytes) {
            return Err(Refusal::MonthlyCeiling {
                retry_after_secs: month.secs_until_next(self.clock.now()),
            });
        }
        inner.reserved.retain(|_, (_, until)| *until > now);
        let reserved: HashMap<SessionId, u64> = inner
            .reserved
            .iter()
            .map(|(s, (bps, _))| (s.clone(), *bps))
            .collect();
        let committed = egress::committed(&inner.load.receivers, &reserved);
        let floor = inner
            .load
            .calls
            .get(call)
            .copied()
            .unwrap_or(0)
            .max(MIN_RECEIVER_FLOOR_BPS);
        if !egress::admits(committed, floor, self.media_budget) {
            return Err(Refusal::Egress);
        }
        inner
            .reserved
            .insert(session.clone(), (floor, now + RESERVATION_TTL));
        Ok(())
    }

    /// `session`'s participation ended: its reservation goes, and so does
    /// its measured floor, at once. The media loop's next measurement
    /// leaves it out too, but makes none once no connection is left: a
    /// leave must not wait for one, or the last measurement before every
    /// receiver left would hold their floors against joins forever.
    pub fn release(&self, session: &SessionId) {
        let mut inner = self.lock();
        inner.reserved.remove(session);
        inner.load.receivers.remove(session);
    }

    /// Add what an earlier process stored for `month`, `bytes` (nothing:
    /// no row), and start admitting. Only the first restore counts.
    pub fn restore(&self, stored: Option<(Month, u64)>) {
        let mut inner = self.lock();
        if inner.restored {
            return;
        }
        let now = self.fold(&mut inner);
        if let Some((month, bytes)) = stored {
            inner.meter.restore(now, month, bytes);
        }
        inner.restored = true;
    }

    /// Whether the month's meter has been restored.
    pub fn is_restored(&self) -> bool {
        self.lock().restored
    }

    /// The month metered and its bytes so far.
    pub fn usage(&self) -> (Month, u64) {
        let mut inner = self.lock();
        let now = self.fold(&mut inner);
        // The month metered: `now`'s, or a later one if the clock stepped
        // back, so the bytes are stored under the month they count toward.
        (inner.meter.month(), inner.meter.used(now))
    }

    /// The month `clock` reads now, after counting what was sent since
    /// the last fold toward it.
    fn fold(&self, inner: &mut Inner) -> Month {
        let month = Month::of(self.clock.now());
        let bytes = self.unmetered.swap(0, Ordering::Relaxed);
        inner.meter.add(month, bytes);
        month
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod tests;
