//! Three lanes of pushes: one for entries that address their user
//! (mentions, replies, DMs and missed calls), one for `message` entries, of
//! which a single message can make one for every `all`-mode member of its
//! channel, and one for a direct call's ring and ring-ended pushes, which
//! are worth nothing once the ring is over. Each has its own queue,
//! drainers, rates and rests, so a flood of one takes none of these from
//! the others. A ring and the ring-ended push that stops it share their
//! lane, so a user's ring-ended push is handled after their ring push has
//! been (a user is in at most one turn of a lane at a time). The call
//! lane's drainers are its own, on top of the others', so rings take none
//! of the drainers mentions and DMs had before calls. A subscription's
//! cooldown and a push service's slots are common to all three
//! (docs/decisions/0024, *Queueing*; 0028, **Pushes and missed calls**).

use super::known::Rests;
use super::queue::{Hold, Limits, Queue, Run};
use super::{CALL_ENDED_KIND, CALL_KIND, Job, Pace, RATE_KEYS};
use crate::notifications::store::kind;
use crate::ratelimit::RateLimiter;

/// One kind of push's queue, rates and rests.
pub struct Lane {
    pub(super) queue: Queue,
    pub(super) sends: RateLimiter,
    pub(super) rests: Rests,
}

/// The lanes.
pub struct Lanes {
    direct: Lane,
    message: Lane,
    call: Lane,
}

/// The drainers of the `message` lane, and again of the call lane, out of
/// `slots` ([`Limits::slots`]): a quarter, and at least one. The one rule
/// for both [`Lanes::new`] and [`CALL_DRAINERS`](super::CALL_DRAINERS).
pub const fn quarter(slots: usize) -> usize {
    if slots < 4 { 1 } else { slots / 4 }
}

impl Lanes {
    /// Lanes that run `run`, with `limits` (of its slots, a [`quarter`]
    /// for `message` entries and the rest for the direct lane; a quarter
    /// again for rings; the other bounds for each lane) and `pace`.
    pub fn new(run: &Run, limits: Limits, pace: &Pace) -> Self {
        let (burst, per_minute) = pace.per_user;
        let lane = |slots| Lane {
            queue: Queue::new(run.clone(), Limits { slots, ..limits }),
            sends: RateLimiter::new(burst, per_minute, RATE_KEYS),
            rests: Rests::default(),
        };
        let few = quarter(limits.slots);
        Self {
            direct: lane(limits.slots.saturating_sub(few).max(1)),
            message: lane(few),
            call: lane(few),
        }
    }

    /// `job`'s lane.
    pub fn of(&self, job: &Job) -> &Lane {
        match job.kind {
            kind::MESSAGE => &self.message,
            CALL_KIND | CALL_ENDED_KIND => &self.call,
            _ => &self.direct,
        }
    }

    /// Pushes queued or being sent.
    pub fn unfinished(&self) -> usize {
        self.direct.queue.unfinished()
            + self.message.queue.unfinished()
            + self.call.queue.unfinished()
    }

    /// Start no push until the returned holds are dropped (tests).
    pub fn hold(&self) -> [Hold; 3] {
        [
            self.direct.queue.hold(),
            self.message.queue.hold(),
            self.call.queue.hold(),
        ]
    }

    /// Drop every push put off and any put off from now on
    /// ([`Queue::stop_delaying`]): at shutdown.
    pub fn stop_delaying(&self) {
        self.direct.queue.stop_delaying();
        self.message.queue.stop_delaying();
        self.call.queue.stop_delaying();
    }

    /// Wait until every push offered so far has been sent or given up on.
    /// Deliveries offer nothing, so a lane seen empty stays so.
    pub async fn flush(&self) {
        self.direct.queue.flush().await;
        self.message.queue.flush().await;
        self.call.queue.flush().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use ofscp_core::Actor;

    use super::*;

    fn job(user: usize, kind: &'static str) -> Job {
        Job {
            owner: Actor::parse_canonical(&format!("user{user}@a.example")).unwrap(),
            kind,
            channel_id: "chn_1".to_owned(),
            group_id: "grp_1".to_owned(),
            message_id: "msg_1".to_owned(),
        }
    }

    #[tokio::test]
    async fn a_flood_of_messages_drops_and_delays_no_mention() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let into = sent.clone();
        let run: Run = Arc::new(move |j: Job| {
            let into = into.clone();
            Box::pin(async move {
                if j.kind == kind::MESSAGE {
                    std::future::pending::<()>().await;
                }
                into.lock().unwrap().push(j.kind);
            })
        });
        let limits = Limits {
            slots: 4,
            per_user: 2,
            total: 8,
        };
        let lanes = Lanes::new(&run, limits, &Pace::default());
        let offer = |j: Job| lanes.of(&j).queue.offer(j);
        for user in 0..100 {
            offer(job(user, kind::MESSAGE));
        }
        assert!(lanes.message.queue.dropped() > 0);
        // Also to a user with `message` pushes waiting.
        offer(job(1, kind::MENTION));
        offer(job(200, kind::REPLY));
        lanes.direct.queue.flush().await;
        let mut sent = sent.lock().unwrap().clone();
        sent.sort_unstable();
        assert_eq!(sent, [kind::MENTION, kind::REPLY]);
        assert_eq!(lanes.direct.queue.dropped(), 0);
    }

    #[tokio::test]
    async fn the_lanes_share_out_the_slots() {
        let run: Run = Arc::new(|_| Box::pin(std::future::ready(())));
        for (slots, want) in [(16, (12, 4, 4)), (4, (3, 1, 1)), (1, (1, 1, 1))] {
            let limits = Limits {
                slots,
                ..Limits::default()
            };
            let l = Lanes::new(&run, limits, &Pace::default());
            let got = (
                l.direct.queue.limits().slots,
                l.message.queue.limits().slots,
                l.call.queue.limits().slots,
            );
            assert_eq!(got, want);
        }
    }
}
