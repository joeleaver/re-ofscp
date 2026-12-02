//! Each caller's share of the group permits (docs/decisions/0026).
//!
//! At most [`super::MAX_JOINS_AT_ONCE`] joins and redemptions, and
//! [`super::MAX_EDITS_AT_ONCE`] other group changes, run at a time over all
//! callers. Without a share of its own, one actor sending joins as fast as
//! it can sign (and dropping each connection) could hold every permit and
//! leave everyone else `503`. So each kind of work also has a cap per
//! actor, and, for remote actors, one per provider: a provider can mint
//! actors at will, so a cap per actor alone would not bound it. Local
//! actors are not capped as a provider: they are this provider's own
//! accounts, each with its own share.
//!
//! A caller at its share is refused before the work takes a permit or
//! reads anything: `429` (the caller is over its own limit), where a full
//! pool is `503` (the provider is).

use std::sync::Arc;

use re_ofscp_types::{Actor, Authority};

use super::ops::GroupError;
use crate::inflight::{KeySlot, PerKey};

/// Most joins and redemptions one actor may have running at a time: a
/// sixteenth of [`super::MAX_JOINS_AT_ONCE`].
pub const MAX_JOINS_PER_ACTOR: usize = super::MAX_JOINS_AT_ONCE / 16;
/// Most joins and redemptions the actors of one remote provider may have
/// running at a time, together: a quarter of [`super::MAX_JOINS_AT_ONCE`].
pub const MAX_JOINS_PER_PROVIDER: usize = super::MAX_JOINS_AT_ONCE / 4;
/// Most other group changes one actor may have running at a time: a
/// sixteenth of [`super::MAX_EDITS_AT_ONCE`].
pub const MAX_EDITS_PER_ACTOR: usize = super::MAX_EDITS_AT_ONCE / 16;
/// Most other group changes the actors of one remote provider may have
/// running at a time, together: a quarter of [`super::MAX_EDITS_AT_ONCE`].
pub const MAX_EDITS_PER_PROVIDER: usize = super::MAX_EDITS_AT_ONCE / 4;

/// The shares of one kind of work.
#[derive(Debug)]
pub(super) struct Shares {
    home: Authority,
    per_actor: Arc<PerKey>,
    per_provider: Arc<PerKey>,
}

/// A caller's share taken: held as long as its permit is.
#[derive(Debug)]
pub(super) struct Share {
    _actor: KeySlot,
    _provider: Option<KeySlot>,
}

impl Shares {
    /// Shares of `per_actor` for each actor and, for actors not under
    /// `home`, `per_provider` for each remote provider.
    pub(super) fn new(home: Authority, per_actor: usize, per_provider: usize) -> Self {
        Self {
            home,
            per_actor: Arc::new(PerKey::new(per_actor)),
            per_provider: Arc::new(PerKey::new(per_provider)),
        }
    }

    /// Take one of `actor`'s share, or [`GroupError::OverShare`] when the
    /// actor, or its remote provider, already has its share running.
    pub(super) fn take(&self, actor: &Actor) -> Result<Share, GroupError> {
        let provider = if actor.is_local_to(&self.home) {
            None
        } else {
            let key = actor.domain().as_str().to_owned();
            Some(
                self.per_provider
                    .try_acquire(key)
                    .ok_or(GroupError::OverShare)?,
            )
        };
        // Identity is `(handle, domain)`: the canonical actor, never the
        // handle alone (security requirement 1).
        let own = self
            .per_actor
            .try_acquire(actor.to_string())
            .ok_or(GroupError::OverShare)?;
        Ok(Share {
            _actor: own,
            _provider: provider,
        })
    }

    /// How many `actor` has running.
    #[cfg(test)]
    pub(super) fn running(&self, actor: &Actor) -> usize {
        self.per_actor.in_flight(&actor.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(s: &str) -> Actor {
        Actor::parse_canonical(s).unwrap()
    }

    fn shares() -> Shares {
        Shares::new(Authority::parse_canonical("home.example").unwrap(), 2, 3)
    }

    #[test]
    fn an_actor_gets_its_share_and_no_more() {
        let s = shares();
        let alice = actor("alice@home.example");
        let held = [s.take(&alice).unwrap(), s.take(&alice).unwrap()];
        assert!(matches!(s.take(&alice), Err(GroupError::OverShare)));
        // Others keep theirs, a namesake elsewhere included.
        assert!(s.take(&actor("bob@home.example")).is_ok());
        assert!(s.take(&actor("alice@remote.example")).is_ok());
        drop(held);
        assert_eq!(s.running(&alice), 0);
        assert!(s.take(&alice).is_ok());
    }

    #[test]
    fn a_remote_provider_shares_one_cap_among_its_actors() {
        let s = shares();
        let mut held: Vec<Share> = ["ann", "ben", "cat"]
            .iter()
            .map(|h| s.take(&actor(&format!("{h}@remote.example"))).unwrap())
            .collect();
        let d = actor("dan@remote.example");
        assert!(matches!(s.take(&d), Err(GroupError::OverShare)));
        // A refusal by the provider's cap leaves the actor's share alone.
        assert_eq!(s.running(&d), 0);
        // Other providers, and local actors, are not held back.
        assert!(s.take(&actor("eve@other.example")).is_ok());
        let locals: Vec<Share> = ["fay", "gus", "hal", "ivy"]
            .iter()
            .map(|h| s.take(&actor(&format!("{h}@home.example"))).unwrap())
            .collect();
        assert_eq!(locals.len(), 4);
        held.pop();
        assert!(s.take(&d).is_ok());
    }
}
