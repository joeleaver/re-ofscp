//! Ending a direct call's ring (§9.7, *Ending a ring*): the callee's
//! `call.decline` and the ring timeout. A caller leaving a ring
//! (`cancelled`) is the ordinary end of a participation (`state.rs`), and
//! answering is a join (`join_apply.rs`). Also who may read a direct
//! call (§9.7, *Who is a participant*).

use ofscp_core::wire::{Call, CallScope, Timestamp};
use ofscp_core::ws::CallEndReason;
use ofscp_core::{Actor, DmId, LocalId};

use super::error::CallError;
use super::events::Effect;
use super::state::Calls;

impl Calls {
    /// The snapshot of `dm_id`'s call for `actor` (§9.2 `GET
    /// /api/dms/{dmId}/call`): only the call's caller and callee read it,
    /// whether or not they hold any message or pointer for the
    /// conversation (§9.7, *Who is a participant*). `None` for anyone
    /// else, and for a conversation with no call here.
    pub fn direct_call_for(&self, dm_id: &DmId, actor: &Actor) -> Option<Call> {
        let scope = CallScope::Direct {
            dm_id: dm_id.clone(),
        };
        let call = self.live_for(&scope)?;
        let parties = call.direct.as_ref()?;
        (parties.caller == *actor || parties.callee == *actor).then(|| call.snapshot())
    }

    /// Whether `dm_id` has a call here and `actor` is its caller or
    /// callee (§9.7 *Who is a participant*). Anyone else is told nothing:
    /// for them the answer is `false` whether or not there is a call.
    pub fn is_direct_party(&self, dm_id: &DmId, actor: &Actor) -> bool {
        let scope = CallScope::Direct {
            dm_id: dm_id.clone(),
        };
        self.live_for(&scope)
            .and_then(|call| call.direct.as_ref())
            .is_some_and(|d| d.caller == *actor || d.callee == *actor)
    }

    /// `call.decline` (§9.7): the callee refuses a ringing call from any of
    /// its connections, so no connection binding is checked. The call ends
    /// `declined` with `endedBy` the callee. A decline from anyone but the
    /// callee of a `ringing` call (the caller, a stranger, an answered or
    /// unknown call) answers `not_found` and changes nothing. The shell
    /// answers `call.declined` after applying the effects.
    pub fn decline(
        &mut self,
        actor: &Actor,
        call: &LocalId,
        now: Timestamp,
    ) -> Result<Vec<Effect>, CallError> {
        let ringing_callee = self.calls.get(call).is_some_and(|c| {
            c.is_ringing() && c.direct.as_ref().is_some_and(|d| &d.callee == actor)
        });
        if !ringing_callee {
            return Err(CallError::NotFound);
        }
        let mut effects = Vec::new();
        self.finish_call(
            call,
            CallEndReason::Declined,
            Some(actor.clone()),
            now,
            &mut effects,
        );
        Ok(effects)
    }

    /// A ring timer fired (§9.7): the call ends `missed` if it is still the
    /// same ring, unanswered. A call that was answered, declined, cancelled
    /// or replaced makes the timer stale, and this does nothing.
    pub fn ring_expired(&mut self, call: &LocalId, generation: u64, now: Timestamp) -> Vec<Effect> {
        let mut effects = Vec::new();
        let current = self.calls.get(call).is_some_and(|c| {
            c.is_ringing()
                && c.direct
                    .as_ref()
                    .is_some_and(|d| d.ring_generation == generation)
        });
        if current {
            self.finish_call(call, CallEndReason::Missed, None, now, &mut effects);
        }
        effects
    }
}
