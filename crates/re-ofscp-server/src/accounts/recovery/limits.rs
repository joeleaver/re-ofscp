//! The silent caps on recovery mail (docs/decisions/0033).
//!
//! A request that passes the per-client budgets (`accounts::limits`,
//! [`Charge::Recovery`](crate::accounts::Charge::Recovery)) is answered
//! `202` before anything about the account is known. The work behind it
//! then sends mail only within three budgets, all charged off the request
//! path, so a refusal changes nothing a caller can see (§4.1.3,
//! lost-conn/ofscp#71: a per-account limit must not show):
//!
//! * per account: one handle cannot be made to mail its owner more than
//!   a few times an hour;
//! * per recovery address: several accounts registered with one victim's
//!   address cannot multiply that;
//! * provider-wide: however many accounts and addresses, the provider
//!   sends at most so many recovery mails an hour.
//!
//! Only accounts that would really be mailed are charged, so the tables
//! hold real accounts and addresses, never arbitrary handles.

use std::sync::{Mutex, PoisonError};

use crate::ratelimit::RateLimiter;

/// Keys tracked per table, at most (each fails closed past it).
const CAPACITY: usize = 100_000;
/// The provider-wide budget's one key.
const PROVIDER: &str = "provider";

/// Which budget refused a mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capped {
    /// The account's.
    Account,
    /// The recovery address's.
    Address,
    /// The provider's.
    Provider,
}

impl Capped {
    /// For logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Address => "address",
            Self::Provider => "provider",
        }
    }
}

/// The recovery-mail budgets.
#[derive(Debug)]
pub struct MailLimits {
    /// Per account: 3 at once, then 6 per hour.
    account: RateLimiter,
    /// Per recovery address (lowercased): 3 at once, then 6 per hour.
    address: RateLimiter,
    /// Provider-wide: 50 at once, then 300 per hour.
    provider: RateLimiter,
    /// Held from the peeks to the takes, so a charge is all or nothing.
    charging: Mutex<()>,
}

impl Default for MailLimits {
    fn default() -> Self {
        Self {
            account: RateLimiter::per_hour(3, 6, CAPACITY),
            address: RateLimiter::per_hour(3, 6, CAPACITY),
            provider: RateLimiter::per_hour(50, 300, 1),
            charging: Mutex::new(()),
        }
    }
}

impl MailLimits {
    /// Charge one mail to `handle` at `address`, at `now`: a token from
    /// each budget, or none and the first budget that refused.
    pub fn charge(&self, handle: &str, address: &str, now: i64) -> Result<(), Capped> {
        let address = address.to_ascii_lowercase();
        let budgets = [
            (&self.account, handle, Capped::Account),
            (&self.address, address.as_str(), Capped::Address),
            (&self.provider, PROVIDER, Capped::Provider),
        ];
        let _held = self.charging.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, _, capped)) = budgets
            .iter()
            .find(|(limiter, key, _)| limiter.peek(key, now).is_err())
        {
            return Err(*capped);
        }
        for (limiter, key, capped) in budgets {
            // Cannot fail after its peek under `charging`; if it ever did,
            // refusing is the safe answer.
            limiter.check(key, now).map_err(|_| capped)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_000_000;

    #[test]
    fn an_account_gets_three_mails_then_six_an_hour() {
        let l = MailLimits::default();
        for _ in 0..3 {
            assert_eq!(l.charge("alice", "alice@example.net", T), Ok(()));
        }
        assert_eq!(
            l.charge("alice", "other@example.net", T),
            Err(Capped::Account)
        );
        assert_eq!(l.charge("alice", "alice@example.net", T + 600), Ok(()));
    }

    #[test]
    fn one_address_is_capped_across_accounts_whatever_its_case() {
        let l = MailLimits::default();
        for h in ["a1", "a2", "a3"] {
            assert_eq!(l.charge(h, "Victim@Example.net", T), Ok(()));
        }
        assert_eq!(
            l.charge("a4", "victim@example.NET", T),
            Err(Capped::Address)
        );
        // The refusal spent nothing of a4's own budget.
        assert_eq!(l.charge("a4", "a4@example.net", T), Ok(()));
    }

    #[test]
    fn the_provider_caps_mail_whatever_the_accounts() {
        let l = MailLimits::default();
        let sent = (0..60)
            .filter(|i| {
                l.charge(&format!("u{i}"), &format!("u{i}@example.net"), T)
                    .is_ok()
            })
            .count();
        assert_eq!(sent, 50);
        assert_eq!(
            l.charge("fresh", "fresh@example.net", T),
            Err(Capped::Provider)
        );
        // 300 an hour: one every 12 s.
        assert_eq!(l.charge("fresh", "fresh@example.net", T + 12), Ok(()));
        assert_eq!(Capped::Provider.as_str(), "provider");
    }
}
