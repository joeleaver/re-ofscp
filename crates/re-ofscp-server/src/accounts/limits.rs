//! Rate limits on the unauthenticated account endpoints (spec §4.1.5;
//! docs/decisions/0004, "Abuse resistance").
//!
//! Every request to `POST /api/auth/login`, `POST /api/auth/device-keys`
//! and `POST /api/auth/register` takes a token for its client (an IPv4
//! address or IPv6 /64) and, for an IPv6 client, for the /48 that /64 sits
//! in, so one subscriber cannot mint fresh budgets by cycling through the
//! 65 536 /64s of its own /48 (`client::ClientKeys`). A registration in
//! open mode, which needs no invite and so creates an account on demand,
//! also takes a token from stricter creation budgets per client and per
//! /48, and from one provider-wide budget that caps account creations per
//! hour whatever the sources.
//!
//! A request is charged to every budget it needs or to none: all are
//! peeked, then all are taken, under one lock, so a refusal by one budget
//! spends nothing from the others, and never adds a key to a table it was
//! refused for.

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
    /// Login, device-key registration, or a registration that an invite
    /// gates (or that closed mode refuses).
    Auth,
    /// A registration in open mode: an account made on demand.
    OpenRegistration,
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
    /// Held from the peeks to the takes, so the charge is all or nothing.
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
            charging: Mutex::new(()),
        }
    }
}

impl AuthLimits {
    /// Charge a request of `client` for `charge` at `now` (unix seconds):
    /// a token from every budget it needs, or none, with the longest wait
    /// among the budgets that refused it.
    pub fn charge(&self, client: &ClientKeys, charge: Charge, now: i64) -> Result<(), Limited> {
        let network = client.network.as_deref();
        let creating = charge == Charge::OpenRegistration;
        let budgets: [Option<(&RateLimiter, &str)>; 5] = [
            Some((&self.source, client.key.as_str())),
            network.map(|n| (&self.network, n)),
            creating.then_some((&self.create_source, client.key.as_str())),
            network
                .filter(|_| creating)
                .map(|n| (&self.create_network, n)),
            creating.then_some((&self.create_provider, PROVIDER)),
        ];
        let _held = self.charging.lock().unwrap_or_else(PoisonError::into_inner);
        let refused = budgets
            .iter()
            .flatten()
            .filter_map(|(limiter, key)| limiter.peek(key, now).err())
            .max_by_key(|l| l.retry_after);
        if let Some(l) = refused {
            return Err(l);
        }
        for (limiter, key) in budgets.iter().flatten() {
            limiter.check(key, now)?;
        }
        Ok(())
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
            assert_eq!(l.charge(&v4(1), Charge::OpenRegistration, T), Ok(()));
        }
        let refused = l.charge(&v4(1), Charge::OpenRegistration, T).unwrap_err();
        assert_eq!(refused.retry_after, 360, "10 per hour");
        // Logins from that address are still fine.
        assert_eq!(l.charge(&v4(1), Charge::Auth, T), Ok(()));
        // Per /48: five creations, whichever /64s they come from.
        for n in 0..5 {
            assert_eq!(l.charge(&v6(n), Charge::OpenRegistration, T), Ok(()));
        }
        assert!(l.charge(&v6(5), Charge::OpenRegistration, T).is_err());
    }

    #[test]
    fn the_provider_caps_creations_whatever_the_sources() {
        let l = AuthLimits::default();
        // 50 addresses with three creations each would be 150.
        let mut made = 0;
        for last in 0..50u8 {
            for _ in 0..3 {
                if l.charge(&v4(last), Charge::OpenRegistration, T).is_ok() {
                    made += 1;
                }
            }
        }
        assert_eq!(made, 50);
        assert!(l.charge(&v4(200), Charge::OpenRegistration, T).is_err());
        // It refills at 300 an hour: one every 12 s.
        assert_eq!(l.charge(&v4(200), Charge::OpenRegistration, T + 12), Ok(()));
    }
}
