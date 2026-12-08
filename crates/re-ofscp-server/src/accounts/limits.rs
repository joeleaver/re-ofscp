//! Rate limits on the unauthenticated account endpoints (spec §4.1.5;
//! docs/decisions/0004, "Abuse resistance").
//!
//! Every request to `POST /api/auth/login`, `POST /api/auth/device-keys`
//! and `POST /api/auth/register` is charged for [`Charge::Auth`]: a token
//! for its client (an IPv4 address or IPv6 /64) and, for an IPv6 client,
//! for the /48 that /64 sits in, so one subscriber cannot mint fresh
//! budgets by cycling through the 65 536 /64s of its own /48
//! (`client::ClientKeys`). A registration in open mode, which needs no
//! invite and so creates an account on demand, is also charged for
//! [`Charge::Creation`] once it has passed the checks that need no state:
//! stricter budgets per client and per /48, and one provider-wide budget
//! that caps account creations per hour whatever the sources. A creation
//! that then fails (a taken handle, a `503`, a server error) is refunded,
//! so only requests that make an account spend those budgets.
//!
//! `POST /api/auth/recover` is also charged for [`Charge::Recovery`]:
//! budgets per client and per /48 only, never per handle, so a refusal
//! (`429`) says nothing about any account (§4.1.3, lost-conn/ofscp#71).
//! The per-account and provider-wide caps on recovery mail are silent
//! (`recovery::limits`).
//!
//! A request is charged to every budget of a charge or to none: all are
//! peeked, then all are taken, under one lock, so a refusal by one budget
//! spends nothing from the others, and never adds a key to a table it was
//! refused for. A refund gives a token back to every budget of the charge
//! under the same lock, never past a budget's burst.

use std::sync::{Mutex, PoisonError};

use crate::client::ClientKeys;
use crate::ratelimit::{Limited, RateLimiter};

/// Keys tracked per table, at most (each table fails closed past it).
const CAPACITY: usize = 100_000;
/// The provider-wide creation budget's one key.
const PROVIDER: &str = "provider";

/// What a request is charged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charge {
    /// Every request to the unauthenticated account endpoints: the
    /// per-client and per-/48 request budgets.
    Auth,
    /// An account made on demand by an open-mode registration, on top of
    /// [`Charge::Auth`]: the creation budgets per client, per /48 and
    /// provider-wide.
    Creation,
    /// A recovery-mail request, on top of [`Charge::Auth`]: the recovery
    /// budgets per client and per /48 (never per handle).
    Recovery,
}

/// The budgets of the unauthenticated account endpoints.
#[derive(Debug)]
pub struct AuthLimits {
    /// Per client: 10 requests at once, then 20 per minute.
    source: RateLimiter,
    /// Per IPv6 /48: 20 at once, then 60 per minute.
    network: RateLimiter,
    /// Open registrations per client: 3 at once, then 10 per hour.
    create_source: RateLimiter,
    /// Open registrations per IPv6 /48: 5 at once, then 20 per hour.
    create_network: RateLimiter,
    /// Open registrations provider-wide: 50 at once, then 300 per hour.
    create_provider: RateLimiter,
    /// Recovery requests per client: 5 at once, then 20 per hour.
    recover_source: RateLimiter,
    /// Recovery requests per IPv6 /48: 10 at once, then 60 per hour.
    recover_network: RateLimiter,
    /// Held around every access to the limiters above (from the peeks to
    /// the takes, and for a refund), so a charge is all or nothing.
    charging: Mutex<()>,
}

impl Default for AuthLimits {
    fn default() -> Self {
        Self {
            source: RateLimiter::new(10, 20, CAPACITY),
            network: RateLimiter::new(20, 60, CAPACITY),
            create_source: RateLimiter::per_hour(3, 10, CAPACITY),
            create_network: RateLimiter::per_hour(5, 20, CAPACITY),
            create_provider: RateLimiter::per_hour(50, 300, 1),
            recover_source: RateLimiter::per_hour(5, 20, CAPACITY),
            recover_network: RateLimiter::per_hour(10, 60, CAPACITY),
            charging: Mutex::new(()),
        }
    }
}

impl AuthLimits {
    /// The budgets `charge` takes from for `client`, with each one's key.
    fn budgets<'a>(
        &'a self,
        client: &'a ClientKeys,
        charge: Charge,
    ) -> impl Iterator<Item = (&'a RateLimiter, &'a str)> {
        let network = client.network.as_deref();
        let source = client.key.as_str();
        let budgets: [Option<(&RateLimiter, &str)>; 3] = match charge {
            Charge::Auth => [
                Some((&self.source, source)),
                network.map(|n| (&self.network, n)),
                None,
            ],
            Charge::Creation => [
                Some((&self.create_source, source)),
                network.map(|n| (&self.create_network, n)),
                Some((&self.create_provider, PROVIDER)),
            ],
            Charge::Recovery => [
                Some((&self.recover_source, source)),
                network.map(|n| (&self.recover_network, n)),
                None,
            ],
        };
        budgets.into_iter().flatten()
    }

    /// Charge a request of `client` for `charge` at `now` (unix seconds):
    /// a token from every budget it needs, or none, with the longest wait
    /// among the budgets that refused it.
    pub fn charge(&self, client: &ClientKeys, charge: Charge, now: i64) -> Result<(), Limited> {
        self.charge_all(client, &[charge], now)
    }

    /// Charge a request of `client` for every one of `charges` at once: a
    /// token from every budget of each, or none at all, with the longest
    /// wait among the budgets that refused it. (Charging them one by one
    /// would leave the first spent when a later one refuses.)
    pub fn charge_all(
        &self,
        client: &ClientKeys,
        charges: &[Charge],
        now: i64,
    ) -> Result<(), Limited> {
        let _held = self.charging.lock().unwrap_or_else(PoisonError::into_inner);
        let budgets = || charges.iter().flat_map(|&c| self.budgets(client, c));
        let refused = budgets()
            .filter_map(|(limiter, key)| limiter.peek(key, now).err())
            .max_by_key(|l| l.retry_after);
        if let Some(l) = refused {
            return Err(l);
        }
        // Every access to these limiters runs under `charging`, so nothing
        // can take a token, or fill a table, between the peeks above and
        // the takes here: a take cannot fail once its peek succeeded. If it
        // ever did, the error still refuses the request (failing closed),
        // though the budgets taken before it stay spent. (No two charges
        // share a budget, so peeking each once is enough.)
        for (limiter, key) in budgets() {
            let taken = limiter.check(key, now);
            debug_assert!(taken.is_ok(), "a take failed after its peek succeeded");
            taken?;
        }
        Ok(())
    }

    /// Give back a charge of `client` for `charge` that bought nothing: a
    /// token to every budget of the charge, at `now`, never past a budget's
    /// burst.
    pub fn refund(&self, client: &ClientKeys, charge: Charge, now: i64) {
        let _held = self.charging.lock().unwrap_or_else(PoisonError::into_inner);
        for (limiter, key) in self.budgets(client, charge) {
            limiter.refund(key, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_000_000;

    fn v6(n: u16) -> ClientKeys {
        ClientKeys {
            key: format!("2001:db8:1:{n:x}::/64"),
            network: Some("2001:db8:1::/48".to_owned()),
        }
    }

    fn v4(last: u8) -> ClientKeys {
        ClientKeys {
            key: format!("203.0.113.{last}"),
            network: None,
        }
    }

    #[test]
    fn one_48_shares_a_budget_across_its_64s() {
        let l = AuthLimits::default();
        for n in 0..20 {
            assert_eq!(l.charge(&v6(n), Charge::Auth, T), Ok(()), "{n}");
        }
        // A fresh /64 of the same /48 is refused, and spends nothing.
        assert!(l.charge(&v6(20), Charge::Auth, T).is_err());
        assert!(l.source.peek(&v6(20).key, T).is_ok());
        // Another /48 and an IPv4 client are unaffected.
        let other = ClientKeys {
            key: "2001:db8:2:1::/64".to_owned(),
            network: Some("2001:db8:2::/48".to_owned()),
        };
        assert_eq!(l.charge(&other, Charge::Auth, T), Ok(()));
        assert_eq!(l.charge(&v4(1), Charge::Auth, T), Ok(()));
    }

    #[test]
    fn a_refusal_spends_nothing_anywhere() {
        let l = AuthLimits::default();
        for _ in 0..10 {
            assert_eq!(l.charge(&v6(1), Charge::Auth, T), Ok(()));
        }
        // The /64 is spent: the /48 keeps its tokens.
        assert!(l.charge(&v6(1), Charge::Auth, T).is_err());
        for n in 2..12 {
            assert_eq!(l.charge(&v6(n), Charge::Auth, T), Ok(()), "{n}");
        }
    }

    #[test]
    fn open_registrations_have_stricter_budgets() {
        let l = AuthLimits::default();
        for _ in 0..3 {
            assert_eq!(l.charge(&v4(1), Charge::Creation, T), Ok(()));
        }
        let refused = l.charge(&v4(1), Charge::Creation, T).unwrap_err();
        assert_eq!(refused.retry_after, 360, "10 per hour");
        // Logins from that address are still fine.
        assert_eq!(l.charge(&v4(1), Charge::Auth, T), Ok(()));
        // Per /48: five creations, whichever /64s they come from.
        for n in 0..5 {
            assert_eq!(l.charge(&v6(n), Charge::Creation, T), Ok(()));
        }
        assert!(l.charge(&v6(5), Charge::Creation, T).is_err());
    }

    #[test]
    fn the_provider_caps_creations_whatever_the_sources() {
        let l = AuthLimits::default();
        // 50 addresses with three creations each would be 150.
        let mut made = 0;
        for last in 0..50u8 {
            for _ in 0..3 {
                if l.charge(&v4(last), Charge::Creation, T).is_ok() {
                    made += 1;
                }
            }
        }
        assert_eq!(made, 50);
        assert!(l.charge(&v4(200), Charge::Creation, T).is_err());
        // It refills at 300 an hour: one every 12 s.
        assert_eq!(l.charge(&v4(200), Charge::Creation, T + 12), Ok(()));
    }

    #[test]
    fn creation_is_charged_apart_from_auth() {
        let l = AuthLimits::default();
        for _ in 0..3 {
            assert_eq!(l.charge(&v6(1), Charge::Creation, T), Ok(()));
        }
        // Creation took nothing from the request budgets.
        assert!(l.source.peek(&v6(1).key, T).is_ok());
        assert_eq!(l.charge(&v6(1), Charge::Auth, T), Ok(()));
        // Nor does a request charge the creation budgets.
        let fresh = AuthLimits::default();
        for _ in 0..10 {
            assert_eq!(fresh.charge(&v4(1), Charge::Auth, T), Ok(()));
        }
        assert!(fresh.create_source.peek(&v4(1).key, T).is_ok());
    }

    #[test]
    fn recovery_requests_have_their_own_budgets_per_client_only() {
        let l = AuthLimits::default();
        for _ in 0..5 {
            assert_eq!(l.charge(&v4(1), Charge::Recovery, T), Ok(()));
        }
        let refused = l.charge(&v4(1), Charge::Recovery, T).unwrap_err();
        assert_eq!(refused.retry_after, 180, "20 per hour");
        // Other clients, and the same client's logins, are unaffected.
        assert_eq!(l.charge(&v4(2), Charge::Recovery, T), Ok(()));
        assert_eq!(l.charge(&v4(1), Charge::Auth, T), Ok(()));
        // Per /48: ten, whichever /64s they come from.
        for n in 0..10 {
            assert_eq!(l.charge(&v6(n), Charge::Recovery, T), Ok(()), "{n}");
        }
        assert!(l.charge(&v6(10), Charge::Recovery, T).is_err());
    }

    #[test]
    fn charging_several_at_once_spends_none_when_one_refuses() {
        let l = AuthLimits::default();
        let both = [Charge::Auth, Charge::Recovery];
        for _ in 0..5 {
            assert_eq!(l.charge_all(&v4(1), &both, T), Ok(()));
        }
        // The recovery budget is spent: refused with its wait, and the
        // auth budget is not charged for the refusals.
        let refused = l.charge_all(&v4(1), &both, T).unwrap_err();
        assert_eq!(refused.retry_after, 180);
        for _ in 0..3 {
            assert!(l.charge_all(&v4(1), &both, T).is_err());
        }
        // Ten auth requests at once, five spent: five remain.
        for i in 0..5 {
            assert_eq!(l.charge(&v4(1), Charge::Auth, T), Ok(()), "{i}");
        }
        assert!(l.charge(&v4(1), Charge::Auth, T).is_err());
    }

    #[test]
    fn refunded_creations_spend_no_budget() {
        let l = AuthLimits::default();
        // 1000 creations that bought nothing, from 20 addresses of one /48
        // and from IPv4: every budget is whole again after each.
        for i in 0..1000u16 {
            let client = if i % 2 == 0 { v6(i % 20) } else { v4(1) };
            assert_eq!(l.charge(&client, Charge::Creation, T), Ok(()), "{i}");
            l.refund(&client, Charge::Creation, T);
        }
        assert_eq!(l.create_provider.peek(PROVIDER, T), Ok(()));
        let made = (0..50u8)
            .flat_map(|last| [last; 3])
            .filter(|&last| l.charge(&v4(last), Charge::Creation, T).is_ok())
            .count();
        assert_eq!(made, 50, "the provider-wide budget is whole");
    }

    #[test]
    fn a_refund_never_lifts_a_budget_past_its_burst() {
        let l = AuthLimits::default();
        // Refunds with nothing charged.
        for _ in 0..10 {
            l.refund(&v6(1), Charge::Creation, T);
        }
        for _ in 0..3 {
            assert_eq!(l.charge(&v6(1), Charge::Creation, T), Ok(()));
        }
        assert!(l.charge(&v6(1), Charge::Creation, T).is_err());
        // One refund gives back one creation, to the /64, the /48 and the
        // provider alike.
        l.refund(&v6(1), Charge::Creation, T);
        assert_eq!(l.charge(&v6(1), Charge::Creation, T), Ok(()));
        assert!(l.charge(&v6(1), Charge::Creation, T).is_err());
        assert_eq!(l.charge(&v6(2), Charge::Creation, T), Ok(()));
        assert_eq!(l.charge(&v6(3), Charge::Creation, T), Ok(()));
        assert!(l.charge(&v6(4), Charge::Creation, T).is_err(), "/48: five");
    }
}
