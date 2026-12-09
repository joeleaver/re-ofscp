//! The forwarding unit's egress per UTC calendar month (0028, *Egress*,
//! *Monthly quota*). Pure: the time is passed in.
//!
//! UDP egress counts toward the project's monthly bandwidth quota, and
//! exceeding that hibernates the whole provider. So the unit meters what
//! it sends per calendar month (UTC) against `CALLS_SFU_MONTHLY_BYTES`,
//! and new `sfu` joins are refused once the month's meter reaches it.

use time::{Date, OffsetDateTime, UtcOffset};

/// A UTC calendar month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Month {
    year: i32,
    /// 1 to 12.
    month: u8,
}

impl Month {
    /// The UTC month `t` falls in.
    pub fn of(t: OffsetDateTime) -> Self {
        let t = t.to_offset(UtcOffset::UTC);
        Self {
            year: t.year(),
            month: u8::from(t.month()),
        }
    }

    /// The month as stored: `YYYY-MM` (years before 0 or after 9999 are
    /// not ones a wall clock reads).
    pub fn key(self) -> String {
        format!("{:04}-{:02}", self.year, self.month)
    }

    /// The first instant of the next month (the last day `time` can
    /// represent, past its range).
    pub fn next_start(self) -> OffsetDateTime {
        let (year, month) = if self.month >= 12 {
            (self.year.saturating_add(1), 1)
        } else {
            (self.year, self.month + 1)
        };
        time::Month::try_from(month)
            .ok()
            .and_then(|m| Date::from_calendar_date(year, m, 1).ok())
            .unwrap_or(Date::MAX)
            .midnight()
            .assume_utc()
    }

    /// Whole seconds from `now` until the next month starts, at least 1.
    pub fn secs_until_next(self, now: OffsetDateTime) -> u64 {
        let left = (self.next_start() - now).whole_seconds();
        u64::try_from(left).unwrap_or(0).max(1)
    }
}

/// The bytes sent in the current month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthMeter {
    month: Month,
    bytes: u64,
}

impl MonthMeter {
    /// A meter at zero for `month`.
    pub fn new(month: Month) -> Self {
        Self { month, bytes: 0 }
    }

    /// The month it is metering.
    pub fn month(&self) -> Month {
        self.month
    }

    /// Count `bytes` sent in `now`'s month. A later month starts the meter
    /// afresh. An earlier one (the wall clock stepped back) still counts
    /// toward the month metered, so a clock step never loses bytes.
    pub fn add(&mut self, now: Month, bytes: u64) {
        self.roll(now);
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// Add what an earlier process stored for `stored_month`, `bytes`, as
    /// of `now`'s month: it counts only if it is the month metered.
    pub fn restore(&mut self, now: Month, stored_month: Month, bytes: u64) {
        self.roll(now);
        if stored_month == self.month {
            self.bytes = self.bytes.saturating_add(bytes);
        }
    }

    /// The bytes sent in `now`'s month: 0 once it is past the month
    /// metered.
    pub fn used(&self, now: Month) -> u64 {
        if now > self.month { 0 } else { self.bytes }
    }

    /// Whether `now`'s month has reached `ceiling`.
    pub fn reached(&self, now: Month, ceiling: u64) -> bool {
        self.used(now) >= ceiling
    }

    fn roll(&mut self, now: Month) {
        if now > self.month {
            *self = Self::new(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const DEC: OffsetDateTime = datetime!(2026-12-31 23:59:59 UTC);
    const JAN: OffsetDateTime = datetime!(2027-01-01 00:00:00 UTC);

    #[test]
    fn a_month_is_the_utc_calendar_month() {
        assert_eq!(Month::of(DEC).key(), "2026-12");
        assert_eq!(Month::of(JAN).key(), "2027-01");
        // 00:30 on the 1st at +01:00 is still the previous month in UTC.
        let east = datetime!(2027-01-01 00:30:00 +01:00);
        assert_eq!(Month::of(east), Month::of(DEC));
        assert!(Month::of(DEC) < Month::of(JAN));
    }

    #[test]
    fn the_next_month_starts_at_utc_midnight_on_the_first() {
        assert_eq!(Month::of(DEC).next_start(), JAN);
        assert_eq!(
            Month::of(datetime!(2027-02-10 12:00 UTC)).next_start(),
            datetime!(2027-03-01 00:00 UTC)
        );
        assert_eq!(Month::of(DEC).secs_until_next(DEC), 1);
        assert_eq!(
            Month::of(DEC).secs_until_next(datetime!(2026-12-31 00:00 UTC)),
            86_400
        );
    }

    #[test]
    fn the_meter_counts_within_a_month_and_starts_afresh_in_the_next() {
        let (dec, jan) = (Month::of(DEC), Month::of(JAN));
        let mut m = MonthMeter::new(dec);
        m.add(dec, 600);
        m.add(dec, 400);
        assert_eq!(m.used(dec), 1_000);
        assert!(m.reached(dec, 1_000));
        assert!(!m.reached(dec, 1_001));
        // A new month reads zero before anything is sent in it...
        assert_eq!(m.used(jan), 0);
        assert!(!m.reached(jan, 1_000));
        // ...and counts from zero once something is.
        m.add(jan, 7);
        assert_eq!((m.month(), m.used(jan)), (jan, 7));
    }

    #[test]
    fn a_clock_stepping_back_never_loses_bytes() {
        let (dec, jan) = (Month::of(DEC), Month::of(JAN));
        let mut m = MonthMeter::new(jan);
        m.add(jan, 10);
        m.add(dec, 5);
        assert_eq!((m.month(), m.used(jan)), (jan, 15));
    }

    #[test]
    fn a_stored_month_is_restored_only_into_the_same_month() {
        let (dec, jan) = (Month::of(DEC), Month::of(JAN));
        let mut m = MonthMeter::new(dec);
        m.add(dec, 100);
        m.restore(dec, dec, 5_000);
        assert_eq!(m.used(dec), 5_100, "what this process sent, and before");
        // A stored December read in January is last month's: not counted.
        let mut m = MonthMeter::new(dec);
        m.restore(jan, dec, 5_000);
        assert_eq!((m.month(), m.used(jan)), (jan, 0));
    }
}
