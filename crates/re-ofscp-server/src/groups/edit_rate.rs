//! How often each caller may change groups (docs/decisions/0026, *Rates*).
//!
//! The shares (`shares.rs`) bound how many changes a caller has running at
//! once, not how many it makes: an actor whose changes finish quickly could
//! still make them without end, and each one is a write and a broadcast to
//! every subscriber of the group. So every group change a caller starts
//! (`entries.rs`: group and channel edits, role, nickname and member
//! changes, leaving, deletions; `invites.rs`: invites created and revoked)
//! also takes a token from a bucket of the actor's and, for a remote actor,
//! one of its provider's, as DM writes do (`dms/mod.rs`). Joins and
//! redemptions are not counted here: they have their own pool and shares.
//! The provider's own changes (`None`) are never counted.
//!
//! The token is taken after the permit, so a change refused `503` (the pool
//! is full) or `429` for its share costs no token; a change refused for its
//! rate gives its permit back at once, having read and written nothing. An
//! invite created or revoked takes no permit (it is one write, not a
//! membership change) and takes its token first, before anything is read.

use re_ofscp_types::Actor;
use re_ofscp_types::Authority;

use super::ops::GroupError;
use crate::ratelimit::RateLimiter;

/// Group changes one actor may make at once, and per minute. Enough for a
/// moderator clearing a raid by hand, far below a script's flood.
pub const PER_ACTOR_BURST: u32 = 30;
pub const PER_ACTOR_PER_MINUTE: u32 = 60;
/// Group changes the actors of one remote provider may make at once, and
/// per minute, together: a provider can mint actors at will.
pub const PER_PROVIDER_BURST: u32 = 300;
pub const PER_PROVIDER_PER_MINUTE: u32 = 600;
/// Keys each bucket tracks before refusing new ones (fail closed).
const CAPACITY: usize = 100_000;

/// The rates, by default the constants above
/// (`AppStateBuilder::group_edit_rates`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EditRates {
    /// Changes one actor may make at once.
    pub actor_burst: u32,
    /// And per minute.
    pub actor_per_minute: u32,
    /// Changes one remote provider's actors may make at once, together.
    pub provider_burst: u32,
    /// And per minute.
    pub provider_per_minute: u32,
}

impl Default for EditRates {
    fn default() -> Self {
        Self {
            actor_burst: PER_ACTOR_BURST,
            actor_per_minute: PER_ACTOR_PER_MINUTE,
            provider_burst: PER_PROVIDER_BURST,
            provider_per_minute: PER_PROVIDER_PER_MINUTE,
        }
    }
}

/// The buckets.
#[derive(Debug)]
pub(crate) struct EditRate {
    home: Authority,
    per_actor: RateLimiter,
    per_provider: RateLimiter,
}

impl EditRate {
    pub(super) fn new(home: Authority, rates: EditRates) -> Self {
        Self {
            home,
            per_actor: RateLimiter::new(rates.actor_burst, rates.actor_per_minute, CAPACITY),
            per_provider: RateLimiter::new(
                rates.provider_burst,
                rates.provider_per_minute,
                CAPACITY,
            ),
        }
    }

    /// Take a token for `actor` at `now` (unix seconds), and one for its
    /// provider when that is not this one: both or neither.
    /// [`GroupError::RateLimited`] otherwise.
    pub(super) fn take(&self, actor: &Actor, now: i64) -> Result<(), GroupError> {
        let me = actor.to_string();
        self.per_actor
            .peek(&me, now)
            .map_err(GroupError::RateLimited)?;
        let remote = !actor.is_local_to(&self.home);
        if remote {
            self.per_provider
                .check(actor.domain().as_str(), now)
                .map_err(GroupError::RateLimited)?;
        }
        // Another change may have taken the actor's last token since the
        // peek: then give the provider's back, so a refused change costs
        // the provider nothing.
        self.per_actor.check(&me, now).map_err(|l| {
            if remote {
                self.per_provider.refund(actor.domain().as_str(), now);
            }
            GroupError::RateLimited(l)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(s: &str) -> Actor {
        Actor::parse_canonical(s).unwrap()
    }

    fn home() -> Authority {
        Authority::parse_canonical("home.example").unwrap()
    }

    #[test]
    fn an_actor_past_its_burst_is_refused_until_it_refills() {
        let rate = EditRate::new(home(), EditRates::default());
        let alice = actor("alice@home.example");
        for _ in 0..PER_ACTOR_BURST {
            rate.take(&alice, 0).unwrap();
        }
        let refused = rate.take(&alice, 0);
        assert!(
            matches!(refused, Err(GroupError::RateLimited(l)) if l.retry_after >= 1),
            "{refused:?}"
        );
        // Others are untouched.
        rate.take(&actor("bob@home.example"), 0).unwrap();
        // One token a second at 60 a minute.
        rate.take(&alice, 1).unwrap();
    }

    #[test]
    fn a_remote_provider_is_bounded_however_many_actors_it_mints() {
        let rate = EditRate::new(home(), EditRates::default());
        let per_actor = usize::try_from(PER_ACTOR_BURST).unwrap();
        let provider = usize::try_from(PER_PROVIDER_BURST).unwrap();
        let mut taken = 0;
        for i in 0.. {
            let a = actor(&format!("user{i}@far.example"));
            if (0..per_actor).all(|_| rate.take(&a, 0).is_ok()) {
                taken += per_actor;
            } else {
                break;
            }
        }
        assert_eq!(taken, provider);
        assert!(matches!(
            rate.take(&actor("fresh@far.example"), 0),
            Err(GroupError::RateLimited(_))
        ));
        // Local actors are never counted as a provider.
        rate.take(&actor("carol@home.example"), 0).unwrap();
        rate.take(&actor("dan@near.example"), 0).unwrap();
    }

    #[test]
    fn an_actor_refused_costs_its_provider_nothing() {
        let rate = EditRate::new(home(), EditRates::default());
        let eve = actor("eve@far.example");
        for _ in 0..PER_ACTOR_BURST {
            rate.take(&eve, 0).unwrap();
        }
        // Eve's refusals take nothing from far.example's bucket.
        for _ in 0..1_000 {
            assert!(rate.take(&eve, 0).is_err());
        }
        let others = PER_PROVIDER_BURST - PER_ACTOR_BURST;
        let mut ok = 0;
        for i in 0..others {
            if rate
                .take(&actor(&format!("other{i}@far.example")), 0)
                .is_ok()
            {
                ok += 1;
            }
        }
        assert_eq!(ok, others);
    }
}
