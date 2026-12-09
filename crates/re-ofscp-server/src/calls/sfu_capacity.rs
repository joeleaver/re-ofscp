//! The forwarding unit's limits, as the hub applies them (0028, *Egress*):
//! admitting a new `sfu` receiver as a join's last check, and keeping the
//! month's egress meter in rhypedb (`SfuEgressMonth` in `schema.rhype`),
//! so a restart never resets it.
//!
//! The meter is restored at startup ([`CallHub::restore_meter`]; until
//! then no new `sfu` receiver is admitted) and written every
//! [`METER_FLUSH_INTERVAL`] and at shutdown ([`CallHub::flush_meter`]).
//! What was sent since the last write is lost with a crash: at most an
//! interval's worth, against a ceiling that leaves 40 % of the project's
//! quota.
//!
//! * **A deploy overlap undercounts, boundedly.** The new process
//!   restores what the old one had stored, and from then on each meters
//!   only its own sending: the old one `d` more bytes until it stops, the
//!   new one `n`. The stored meter takes the higher of their totals, so
//!   the month is short by `min(d, n)` bytes, never more than what the old
//!   process sent during the overlap: bounded by the overlap's length, and
//!   absorbed by the ceiling's margin.
//! * **No database at startup refuses every `sfu` join.** Until the meter
//!   is restored, a new `sfu` receiver gets 503 (fail closed: admitting
//!   it could exceed a ceiling already reached). The restore is retried
//!   with backoff ([`RESTORE_RETRY_MIN`] up to [`RESTORE_RETRY_MAX`]), and
//!   joins are admitted from the first success.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{CallTopology, SessionId};
use serde::Deserialize;

use super::hub::{CallHub, ICE_RETRY_AFTER_SECS};
use super::sfu::{Capacity, Month, Refusal, Sfu};
use super::{CallError, JoinKind, JoinPlan, Unavailable};
use crate::db::{Db, DbError, Ql};

/// How often the month's meter is written.
pub const METER_FLUSH_INTERVAL: Duration = Duration::from_secs(10);

/// Seconds a joiner refused for the egress budget is told to wait.
pub const EGRESS_RETRY_AFTER_SECS: u64 = 30;

/// The first and longest wait between attempts to restore the meter.
const RESTORE_RETRY_MIN: Duration = Duration::from_millis(500);
const RESTORE_RETRY_MAX: Duration = Duration::from_secs(30);

/// The month's meter in rhypedb: one `SfuEgressMonth` row per month.
#[derive(Debug, Clone)]
pub struct MeterStore {
    db: Arc<Db>,
    /// The month whose row this store has seen stored, and the least the
    /// row is known to hold: what this process last wrote or found there.
    /// The stored meter never goes down, so a write of no more than that
    /// would change nothing and is skipped.
    stored: Arc<Mutex<Option<(Month, u64)>>>,
}

#[derive(Deserialize)]
struct Row {
    bytes: i64,
}

impl MeterStore {
    /// A store over `db`.
    pub fn new(db: Arc<Db>) -> Self {
        Self {
            db,
            stored: Arc::new(Mutex::new(None)),
        }
    }

    /// What is stored for `month`, if anything.
    pub async fn load(&self, month: Month) -> Result<Option<u64>, DbError> {
        let q = Ql::new("SfuEgressMonth.filter(.month == ")
            .str(&month.key())
            .raw(").limit(1)");
        let rows = self.db.fetch::<Row>(&q).await?;
        let stored = rows
            .first()
            .map(|r| u64::try_from(r.data.bytes).unwrap_or(0));
        if let Some(bytes) = stored {
            self.seen(month, bytes);
        }
        Ok(stored)
    }

    /// Store `bytes` for `month`, unless a higher value is stored: the
    /// stored meter never goes down, however writers race (a process
    /// still running beside its replacement during a deploy). Nothing is
    /// written when the row is known to hold `bytes` already (an idle
    /// unit's flushes), and once the month's row is known to exist only
    /// the raise is tried.
    pub async fn save(&self, month: Month, bytes: u64) -> Result<(), DbError> {
        let known = self.known(month);
        if known.is_some_and(|at_least| bytes <= at_least) {
            return Ok(());
        }
        let key = month.key();
        let b = i64::try_from(bytes).unwrap_or(i64::MAX);
        let raise = || {
            Ql::new("SfuEgressMonth.filter(.month == ")
                .str(&key)
                .raw(" && .bytes < ")
                .int(b)
                .raw(").update({ bytes: ")
                .int(b)
                .raw(" })")
        };
        let raised = !self
            .db
            .write_one_object(&raise())
            .await?
            .into_objects()
            .is_empty();
        // Raised, or the row exists and already holds as much.
        if raised || known.is_some() {
            self.seen(month, bytes);
            return Ok(());
        }
        // Nothing below `bytes`: no row yet, or one already as high.
        let create = Ql::new("SfuEgressMonth.create({ month: ")
            .str(&key)
            .raw(", bytes: ")
            .int(b)
            .raw(" })");
        match self.db.write_one_object(&create).await {
            Ok(_) => {}
            // Created meanwhile: raise it if it is lower.
            Err(DbError::Conflict(_)) => {
                self.db.write_one_object(&raise()).await?;
            }
            Err(e) => return Err(e),
        }
        self.seen(month, bytes);
        Ok(())
    }

    /// The least `month`'s row is known to hold, if it is known to exist.
    fn known(&self, month: Month) -> Option<u64> {
        let stored = *self.stored.lock().unwrap_or_else(PoisonError::into_inner);
        stored.filter(|(m, _)| *m == month).map(|(_, b)| b)
    }

    /// `month`'s row holds at least `bytes`.
    fn seen(&self, month: Month, bytes: u64) {
        let mut stored = self.stored.lock().unwrap_or_else(PoisonError::into_inner);
        let at_least = match *stored {
            Some((m, b)) if m == month => b.max(bytes),
            _ => bytes,
        };
        *stored = Some((month, at_least));
    }
}

impl CallHub {
    /// The forwarding unit's budget, ceiling and meter, when there is a
    /// unit.
    pub fn sfu_capacity(&self) -> Option<&Arc<Capacity>> {
        self.sfu().map(Sfu::capacity)
    }

    /// The last check of a join, after every one §9.3 orders: a join that
    /// adds a receiver to an `sfu` call (starting it, entering it or
    /// answering it) must fit the forwarding unit's capacity (0028,
    /// *Egress*). A resume or a same-call swap adds none, so a call
    /// already running is never cut off. Admitted, the joiner's share is
    /// reserved; refused, nothing changes. `fresh_call` and `session` are
    /// the ids the join will use if it starts a call or adds a session.
    pub(super) fn admit_receiver(
        &self,
        plan: &JoinPlan,
        fresh_call: &LocalId,
        session: &SessionId,
    ) -> Result<(), CallError> {
        let adds = matches!(
            plan.kind,
            JoinKind::Start | JoinKind::Enter | JoinKind::Answer
        );
        if plan.topology != CallTopology::Sfu || !adds {
            return Ok(());
        }
        // The policy offers `sfu` only with a unit.
        let Some(capacity) = self.sfu_capacity() else {
            return Ok(());
        };
        let call = plan.call.as_ref().unwrap_or(fresh_call);
        capacity
            .admit(call, session, Instant::now())
            .map_err(|refusal| {
                let (retry_after_secs, cause) = match refusal {
                    Refusal::Starting => (ICE_RETRY_AFTER_SECS, Unavailable::Starting),
                    Refusal::Egress => (EGRESS_RETRY_AFTER_SECS, Unavailable::Egress),
                    Refusal::MonthlyCeiling { retry_after_secs } => {
                        (retry_after_secs, Unavailable::MonthlyCeiling)
                    }
                };
                CallError::ServiceUnavailable {
                    retry_after_secs,
                    cause,
                }
            })
    }

    /// Restore the month's meter from what an earlier process stored, and
    /// start admitting `sfu` receivers. Without a forwarding unit, nothing.
    pub async fn restore_meter(&self) -> Result<(), DbError> {
        let Some(capacity) = self.sfu_capacity() else {
            return Ok(());
        };
        let (month, _) = capacity.usage();
        let stored = self.meter.load(month).await?;
        capacity.restore(stored.map(|bytes| (month, bytes)));
        Ok(())
    }

    /// Write the month's meter. Nothing before it is restored (it would
    /// hold only this process's bytes), nor without a forwarding unit.
    pub async fn flush_meter(&self) -> Result<(), DbError> {
        let Some(capacity) = self.sfu_capacity() else {
            return Ok(());
        };
        if !capacity.is_restored() {
            return Ok(());
        }
        let (month, bytes) = capacity.usage();
        self.meter.save(month, bytes).await
    }

    /// Restore the meter, retrying until the database answers, then write
    /// it every [`METER_FLUSH_INTERVAL`], for as long as the process runs.
    /// Returns at once without a forwarding unit.
    pub async fn meter_forever(self: Arc<Self>) {
        if self.sfu_capacity().is_none() {
            return;
        }
        let mut wait = RESTORE_RETRY_MIN;
        loop {
            match self.restore_meter().await {
                Ok(()) => {
                    tracing::info!("sfu egress meter restored");
                    break;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "sfu egress meter not restored yet; new sfu joins get 503 until it is"
                    );
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(RESTORE_RETRY_MAX);
                }
            }
        }
        let mut tick = tokio::time::interval(METER_FLUSH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = self.flush_meter().await {
                tracing::warn!(error = %e, "writing the sfu egress meter failed; retrying");
            }
        }
    }
}
