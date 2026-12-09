//! What delivery remembers about users, in memory: who has no subscription
//! (their pushes are not worth a place in a queue or a read), and whose
//! push service took long over their last push (they rest before the next).
//!
//! Losing any of it costs a read or a busy drainer, nothing else.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// Most users remembered as having no subscription.
const MAX_NONE: usize = 100_000;
/// How long that is believed before it is read again.
const BELIEVED: Duration = Duration::from_secs(10 * 60);
/// A push whose service took no longer than this is followed by no rest.
const BRISK: Duration = Duration::from_secs(1);
/// A longer one, by a rest this many times as long, so the time one user's
/// service takes is at most about a fifth of a drainer's.
const REST: u32 = 4;
/// Past this many rests, ended ones are forgotten.
const MAX_RESTS: usize = 1024;

#[derive(Default)]
struct NoneState {
    /// When each was found to have none.
    users: HashMap<String, Instant>,
    /// Subscribes so far.
    epoch: u64,
}

/// Users known to have no subscription. Only this process subscribes
/// anyone, so it stays true until [`Nobody::subscribed`], except that a
/// write given up on can still happen later: so it is believed for
/// [`BELIEVED`] only.
#[derive(Default)]
pub struct Nobody(Mutex<NoneState>);

impl Nobody {
    fn lock(&self) -> MutexGuard<'_, NoneState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `user` is known, at `now`, to have no subscription.
    pub fn contains(&self, user: &str, now: Instant) -> bool {
        let s = self.lock();
        s.users.get(user).is_some_and(|at| now < *at + BELIEVED)
    }

    /// Now, to be taken before reading a user's subscriptions.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// `user` had none when read at `epoch`, at `now`. Ignored if anyone subscribed
    /// since: the read may have missed it.
    pub fn none_at(&self, user: &str, epoch: u64, now: Instant) {
        let mut s = self.lock();
        if s.epoch != epoch {
            return;
        }
        if s.users.len() >= MAX_NONE {
            s.users.clear();
        }
        s.users.insert(user.to_owned(), now);
    }

    /// Report that `user` has subscribed when the result is dropped, also by
    /// a cancelled request.
    pub fn told_on_drop(&self, user: String) -> Told<'_> {
        Told {
            nobody: self,
            user: Some(user),
        }
    }

    /// `user` has subscribed (after the row is written).
    pub fn subscribed(&self, user: &str) {
        let mut s = self.lock();
        s.epoch += 1;
        s.users.remove(user);
    }
}

/// Reports that a user subscribed when dropped, unless withdrawn.
pub struct Told<'a> {
    nobody: &'a Nobody,
    /// `None` once there is nothing to report.
    user: Option<String>,
}

impl Told<'_> {
    /// Report nothing: it is certain that nothing was written.
    pub fn withdraw(mut self) {
        self.user = None;
    }
}

impl Drop for Told<'_> {
    fn drop(&mut self) {
        if let Some(user) = &self.user {
            self.nobody.subscribed(user);
        }
    }
}

/// Users who rest after a push that took long.
#[derive(Default)]
pub struct Rests(Mutex<HashMap<String, Instant>>);

impl Rests {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When `user`'s rest ends, if they rest at `now`.
    pub fn until(&self, user: &str, now: Instant) -> Option<Instant> {
        self.lock().get(user).copied().filter(|until| now < *until)
    }

    /// Whether `user` rests at `now`.
    pub fn resting(&self, user: &str, now: Instant) -> bool {
        self.until(user, now).is_some()
    }

    /// A push to `user` ended at `now`; their push service took `took`.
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
        let t = Instant::now();
        n.none_at("bob", n.epoch(), t);
        n.none_at("carol", n.epoch(), t);
        assert!(n.contains("bob", t));
        let epoch = n.epoch();
        n.told_on_drop("bob".to_owned()).withdraw();
        assert!(n.contains("bob", t) && n.epoch() == epoch);
        drop(n.told_on_drop("bob".to_owned()));
        assert!(!n.contains("bob", t) && n.contains("carol", t));
        // Nor is it believed for ever.
        assert!(!n.contains("carol", t + BELIEVED));
    }

    #[test]
    fn a_read_a_subscribe_overtook_tells_nothing() {
        let n = Nobody::default();
        let before = n.epoch();
        n.subscribed("bob");
        n.none_at("bob", before, Instant::now());
        assert!(!n.contains("bob", Instant::now()));
    }

    #[test]
    fn a_slow_push_is_followed_by_a_rest() {
        let (r, t) = (Rests::default(), Instant::now());
        r.ended("bob", Duration::from_secs(1), t);
        assert!(!r.resting("bob", t));
        r.ended("bob", Duration::from_secs(5), t);
        assert!(r.resting("bob", t + Duration::from_secs(19)));
        assert_eq!(r.until("bob", t), Some(t + Duration::from_secs(20)));
        assert!(!r.resting("carol", t));
        assert!(!r.resting("bob", t + Duration::from_secs(20)));
        // A shorter one later does not cut it short.
        r.ended("bob", Duration::from_secs(2), t);
        assert!(r.resting("bob", t + Duration::from_secs(19)));
    }
}
