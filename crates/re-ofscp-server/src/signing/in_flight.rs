//! Signed requests of guest accounts still being handled (§4.8.1;
//! docs/decisions/0032, *Writes that land late*).
//!
//! A request whose signature verified just before a guest was frozen for
//! its upgrade may still write a record under the guest's name after the
//! upgrade re-keyed that table. The upgrade cannot see such a write
//! coming, but it can wait for it to be over: the signature layer counts,
//! per guest actor, the verified requests whose handlers are still
//! running, and the upgrade's last pass waits until the guest has none.
//!
//! Only guest actors (handle starting `guest_`, a prefix no full account
//! may take) are counted, so other requests pay nothing but the prefix
//! test.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use re_ofscp_types::Actor;

use crate::accounts::GUEST_PREFIX;

/// How many verified requests of each guest actor are being handled.
#[derive(Debug, Default)]
pub struct InFlight {
    by_actor: Mutex<HashMap<String, usize>>,
}

/// A request being handled: counted until dropped.
#[derive(Debug)]
pub struct Busy {
    registry: Arc<InFlight>,
    actor: String,
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut map = self
            .registry
            .by_actor
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.actor) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.actor);
            }
        }
    }
}

impl InFlight {
    /// Count a verified request of `actor` until the guard is dropped;
    /// `None` (nothing counted) unless `actor` is a guest.
    pub fn enter(self: &Arc<Self>, actor: &Actor) -> Option<Busy> {
        if !actor.handle().starts_with(GUEST_PREFIX) {
            return None;
        }
        let key = actor.to_string();
        *self
            .by_actor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key.clone())
            .or_insert(0) += 1;
        Some(Busy {
            registry: self.clone(),
            actor: key,
        })
    }

    /// Whether a request of `actor` is still being handled.
    pub fn busy(&self, actor: &Actor) -> bool {
        self.by_actor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&actor.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(handle: &str) -> Actor {
        Actor::parse_canonical(&format!("{handle}@p.example")).unwrap()
    }

    #[test]
    fn a_guest_is_busy_while_a_request_of_its_is_handled() {
        let registry = Arc::new(InFlight::default());
        let guest = actor("guest_ab12");
        let a = registry.enter(&guest);
        let b = registry.enter(&guest);
        assert!(a.is_some() && registry.busy(&guest));
        drop(a);
        assert!(registry.busy(&guest));
        drop(b);
        assert!(!registry.busy(&guest));
    }

    #[test]
    fn a_full_account_is_not_counted() {
        let registry = Arc::new(InFlight::default());
        let alice = actor("alice");
        assert!(registry.enter(&alice).is_none());
        assert!(!registry.busy(&alice));
    }
}
