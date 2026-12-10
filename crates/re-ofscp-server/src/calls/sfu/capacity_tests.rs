use std::sync::atomic::AtomicI64;

use time::OffsetDateTime;
use time::macros::datetime;

use super::*;
use crate::calls::test_support::{id, sid};

/// A clock the test sets.
struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst))
            .unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }
}

impl TestClock {
    fn at(t: OffsetDateTime) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(t.unix_timestamp())))
    }
    fn set(&self, t: OffsetDateTime) {
        self.0.store(t.unix_timestamp(), Ordering::SeqCst);
    }
}

const DEC: OffsetDateTime = datetime!(2026-12-31 23:00:00 UTC);
const JAN: OffsetDateTime = datetime!(2027-01-01 00:00:00 UTC);

/// A capacity whose media budget is `media_bps` (the egress budget in
/// bytes is set so that 75 % of it in bits is exactly that) and whose
/// ceiling is `monthly` bytes, restored with nothing stored.
fn capacity(media_bps: u64, monthly: u64, clock: Arc<TestClock>) -> Capacity {
    let config = SfuConfig {
        enabled: true,
        public_addr: None,
        guest_port: 24_000,
        max_participants: 25,
        max_video_tracks: 16,
        egress_bytes_per_sec: media_bps / 6,
        monthly_bytes: monthly,
    };
    let c = Capacity::new(&config, clock);
    assert_eq!(c.media_budget(), media_bps, "pick a multiple of 6");
    c.restore(None);
    c
}

fn load(receivers: &[(&str, u64)], calls: &[(&str, u64)]) -> Load {
    Load {
        receivers: receivers.iter().map(|(s, b)| (sid(s), *b)).collect(),
        calls: calls.iter().map(|(c, b)| (id(c), *b)).collect(),
    }
}

#[test]
fn a_join_is_refused_once_even_its_floor_would_not_fit() {
    let c = capacity(660_000, u64::MAX, TestClock::at(DEC));
    let now = Instant::now();
    // 400 kbit/s of floors; the call's new receiver would need 150.
    c.publish(load(
        &[("cps_a", 200_000), ("cps_b", 200_000)],
        &[("call_1", 150_000)],
    ));
    assert_eq!(c.admit(&id("call_1"), &sid("cps_c"), now), Ok(()));
    // 550 committed (c's reservation): another 150 would be 700 of 660.
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_d"), now),
        Err(Refusal::Egress)
    );
    // A call with nothing measured needs the least a receiver needs, 64.
    assert_eq!(c.admit(&id("call_2"), &sid("cps_e"), now), Ok(()));
    assert_eq!(
        c.admit(&id("call_2"), &sid("cps_f"), now),
        Err(Refusal::Egress),
        "614 + 64 is over 660"
    );
}

#[test]
fn a_reservation_holds_until_it_expires_or_its_session_ends() {
    let c = capacity(120_000, u64::MAX, TestClock::at(DEC));
    let t0 = Instant::now();
    assert_eq!(c.admit(&id("call_1"), &sid("cps_a"), t0), Ok(()));
    // 64 reserved: a second 64 does not fit in 120.
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_b"), t0),
        Err(Refusal::Egress)
    );
    // Measured below its reservation, a still counts at the reservation.
    c.publish(load(&[("cps_a", 10_000)], &[]));
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_b"), t0 + RESERVATION_TTL / 2),
        Err(Refusal::Egress)
    );
    // Past the hold it counts as measured.
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_b"), t0 + RESERVATION_TTL),
        Ok(())
    );
    // b's participation ends: its reservation goes at once.
    c.release(&sid("cps_b"));
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_c"), t0 + RESERVATION_TTL),
        Ok(())
    );
}

/// A leave drops the receiver's measured floor at once: when every
/// receiver of a full unit leaves before the media loop measures again
/// (it measures nothing once no connection is left), joins are admitted.
#[test]
fn a_released_receivers_measured_floor_no_longer_holds_joins_back() {
    let c = capacity(600_000, u64::MAX, TestClock::at(DEC));
    let now = Instant::now();
    c.publish(load(
        &[("cps_a", 280_000), ("cps_b", 280_000)],
        &[("call_1", 100_000)],
    ));
    assert_eq!(
        c.admit(&id("call_2"), &sid("cps_c"), now),
        Err(Refusal::Egress),
        "560 + 64 is over 600"
    );
    c.release(&sid("cps_a"));
    c.release(&sid("cps_b"));
    assert_eq!(c.admit(&id("call_2"), &sid("cps_c"), now), Ok(()));
    assert_eq!(c.admit(&id("call_2"), &sid("cps_d"), now), Ok(()));
}

#[test]
fn bytes_sent_are_metered_with_their_headers_per_utc_month() {
    let clock = TestClock::at(DEC);
    let c = capacity(600_000, u64::MAX, clock.clone());
    c.sent(1_000);
    c.sent(72);
    assert_eq!(
        c.usage(),
        (Month::of(DEC), 1_072 + 2 * DATAGRAM_OVERHEAD_BYTES)
    );
    clock.set(JAN);
    assert_eq!(c.usage(), (Month::of(JAN), 0), "a new month starts at 0");
    c.sent(2);
    assert_eq!(c.usage(), (Month::of(JAN), 2 + DATAGRAM_OVERHEAD_BYTES));
}

#[test]
fn new_joins_are_refused_once_the_month_reaches_the_ceiling() {
    let clock = TestClock::at(DEC);
    let c = capacity(600_000, 1_000, clock.clone());
    let now = Instant::now();
    // 971 + 28 = 999 bytes: under the ceiling of 1 000.
    c.sent(971);
    assert_eq!(c.admit(&id("call_1"), &sid("cps_a"), now), Ok(()));
    // An empty datagram's headers: 1 027, over.
    c.sent(0);
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_b"), now),
        Err(Refusal::MonthlyCeiling {
            retry_after_secs: 3_600
        }),
        "retry when January starts, an hour away"
    );
    // The next month admits again.
    clock.set(JAN);
    assert_eq!(c.admit(&id("call_1"), &sid("cps_b"), now), Ok(()));
}

#[test]
fn nothing_is_admitted_before_the_meter_is_restored() {
    let config = SfuConfig {
        enabled: true,
        public_addr: None,
        guest_port: 24_000,
        max_participants: 25,
        max_video_tracks: 16,
        egress_bytes_per_sec: 1_000_000,
        monthly_bytes: 1_000,
    };
    let c = Capacity::new(&config, TestClock::at(DEC));
    let now = Instant::now();
    c.sent(10);
    assert_eq!(
        c.admit(&id("call_1"), &sid("cps_a"), now),
        Err(Refusal::Starting)
    );
    assert!(!c.is_restored());
    // An earlier process stored 990 this month: with the 38 sent since
    // start, the ceiling is reached.
    c.restore(Some((Month::of(DEC), 990)));
    assert!(c.is_restored());
    assert_eq!(c.usage(), (Month::of(DEC), 1_028));
    assert!(matches!(
        c.admit(&id("call_1"), &sid("cps_a"), now),
        Err(Refusal::MonthlyCeiling { .. })
    ));
}
