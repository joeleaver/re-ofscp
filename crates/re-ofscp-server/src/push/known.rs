//! What delivery remembers about users, in memory: who has no subscription
//! (their pushes are not worth a place in a queue or a read), and whose
//! last push held a drainer for long (they rest before the next).
//!
//! Losing it, or any of it, costs a read or a wait, nothing else.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// Most users remembered as having no subscription.
const MAX_NONE: usize = 100_000;
/// A turn this short is followed by no rest.
const BRISK: Duration = Duration::from_secs(1);
/// A longer one, by a rest this many times as long, so one user holds a
/// drainer for at most a fifth of the time.
const REST: u32 = 4;
/// Past this many rests, ended ones are forgotten.
const MAX_RESTS: usize = 1024;

#[derive(Default)]
struct NoneState {
    users: HashSet<String>,
    /// Subscribes so far.
    epoch: u64,
}

/// Users known to have no subscription. Only this process subscribes
/// anyone, so it stays true until [`Nobody::subscribed`].
#[derive(Default)]
pub struct Nobody(Mutex<NoneState>);

impl Nobody {
    fn lock(&self) -> MutexGuard<'_, NoneState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `user` is known to have no subscription.
    pub fn contains(&self, user: &str) -> bool {
        self.lock().users.contains(user)
    }

    /// Now, to be taken before reading a user's subscriptions.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// `user` had none when read at `epoch`. Ignored if anyone subscribed
    /// since: the read may have missed it.
    pub fn none_at(&self, user: &str, epoch: u64) {
        let mut s = self.lock();
        if s.epoch != epoch {
            return;
        }
        if s.users.len() >= MAX_NONE {
            s.users.clear();
        }
        s.users.insert(user.to_owned());
    }

    /// `user` has subscribed (after the row is written).
    pub fn subscribed(&self, user: &str) {
        let mut s = self.lock();
        s.epoch += 1;
        s.users.remove(user);
    }
}

/// Users who rest after a push that took long.
#[derive(Default)]
pub struct Rests(Mutex<HashMap<String, Instant>>);

impl Rests {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `user` rests at `now`.
    pub fn resting(&self, user: &str, now: Instant) -> bool {
        self.lock().get(user).is_some_and(|until| now < *until)
    }

    /// A push to `user` ended at `now`, having taken `took`.
    pub fn ended(&self, user: &str, took: Duration, now: Instant) {
        if took <= BRISK {
            return;
        }
        let mut s = self.lock();
        if s.len() >= MAX_RESTS {
            s.retain(|_, until| now < *until);
        }
        let until = now + took * REST;
        let at = s.entry(user.to_owned()).or_insert(until);
        *at = (*at).max(until);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_is_known_to_have_none_until_they_subscribe() {
        let n = Nobody::default();
        n.none_at("bob", n.epoch());
        n.none_at("carol", n.epoch());
        assert!(n.contains("bob"));
        n.subscribed("bob");
        assert!(!n.contains("bob") && n.contains("carol"));
    }

    #[test]
    fn a_read_a_subscribe_overtook_tells_nothing() {
        let n = Nobody::default();
        let before = n.epoch();
        n.subscribed("bob");
        n.none_at("bob", before);
        assert!(!n.contains("bob"));
    }

    #[test]
    fn a_slow_push_is_followed_by_a_rest() {
        let (r, t) = (Rests::default(), Instant::now());
        r.ended("bob", Duration::from_secs(1), t);
        assert!(!r.resting("bob", t));
        r.ended("bob", Duration::from_secs(5), t);
        assert!(r.resting("bob", t + Duration::from_secs(19)));
        assert!(!r.resting("carol", t));
        assert!(!r.resting("bob", t + Duration::from_secs(20)));
        // A shorter one later does not cut it short.
        r.ended("bob", Duration::from_secs(2), t);
        assert!(r.resting("bob", t + Duration::from_secs(19)));
    }
}
