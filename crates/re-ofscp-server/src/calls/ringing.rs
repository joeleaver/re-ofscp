//! The shell's side of direct calls (§9.7; 0028, *Direct calls*): the ring
//! check through the [`RingGate`] seam, the ring rate limit, the `call.ring`
//! a connection gets when it authenticates mid-ring, and the conversation's
//! call for `GET /api/dms/{dmId}/call`.
//!
//! The ring check is the DM layer's (`dms/ring.rs`): who may ring is who
//! may send the callee a DM, less a sender whose DMs arrive as message
//! requests (§9.7 *Who may ring*, §6.8, §6.9). The hub holds the gate
//! weakly, as it holds the WebSocket hub: the DM layer holds that hub,
//! which holds this one.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use ofscp_core::wire::Call;
use ofscp_core::ws::{CallEvent, Event};
use ofscp_core::{Actor, DmId};
use tokio::time::Instant;

use super::hub::{CallHub, ws_error};
use super::{CallError, RingCheck};
use crate::ws::ConnId;
use crate::ws::protocol::WsError;

/// Why a ring check could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RingGateError {
    /// Finding the callee from the `dmId` needs a derivation the caller
    /// has no token for (`dms::participants`): `too_many_requests`.
    #[error("too many conversation lookups")]
    RateLimited {
        /// Seconds until a retry may succeed.
        retry_after_secs: u64,
    },
    /// A lookup failed.
    #[error("{0}")]
    Unavailable(String),
}

/// Boxed future returned by [`RingGate::check`].
pub type RingFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RingCheck, RingGateError>> + Send + 'a>>;

/// The §9.7 ring check, as for a DM delivery. Implemented by `dms::Dms`.
pub trait RingGate: Send + Sync {
    /// Whether `caller` may ring in `dm_id`, naming the callee `to` (or
    /// leaving it to be found from the `dmId`): §7.4 *Sending*'s
    /// recipient rule, then §6.9's delivery decision. Changes nothing a
    /// refusal would have to undo.
    fn check<'a>(
        &'a self,
        caller: &'a Actor,
        dm_id: &'a DmId,
        to: Option<&'a Actor>,
    ) -> RingFuture<'a>;
}

impl CallHub {
    /// Make direct calls' ring checks through `gate` from now on. Called
    /// once, where the state is built (`calls::host`).
    pub fn attach_ring_gate(&self, gate: Weak<dyn RingGate>) {
        if self.ring_gate.set(gate).is_err() {
            tracing::error!("the ring gate was attached twice; the first attachment stands");
        }
    }

    /// The ring check of `caller`'s join of `dm_id` (§9.7, *Ringing*):
    /// [`RingCheck::Unchecked`] when the conversation has a call here and
    /// `caller` is one of its two parties (the check does not apply to
    /// them), else the gate's answer. Anyone else is checked whether or
    /// not there is a call, so their join takes the same path, spends the
    /// same tokens and gets the same answer either way: a call's existence
    /// is no one's business but its parties' (§7.4, security requirement
    /// 9). A provider with no gate attached, or shutting down, cannot
    /// check: `service_unavailable`.
    pub(super) async fn ring_check(
        &self,
        caller: &Actor,
        dm_id: &DmId,
        to: Option<&Actor>,
    ) -> Result<RingCheck, WsError> {
        if self.book().lock().is_direct_party(dm_id, caller) {
            return Ok(RingCheck::Unchecked);
        }
        self.ring_check_now(caller, dm_id, to).await
    }

    /// The gate's ring check, whether or not the conversation has a call:
    /// never [`RingCheck::Unchecked`].
    pub(super) async fn ring_check_now(
        &self,
        caller: &Actor,
        dm_id: &DmId,
        to: Option<&Actor>,
    ) -> Result<RingCheck, WsError> {
        let Some(gate) = self.ring_gate.get().and_then(Weak::upgrade) else {
            return Err(unavailable("no ring gate is attached"));
        };
        match gate.check(caller, dm_id, to).await {
            // A gate never skips the check; one that did would ring
            // nobody.
            Ok(RingCheck::Unchecked) => Ok(RingCheck::Unknown),
            Ok(check) => Ok(check),
            Err(RingGateError::RateLimited { retry_after_secs }) => Err(ws_error(
                CallError::TooManyRequests { retry_after_secs },
                "too many conversation lookups; slow down",
            )),
            Err(RingGateError::Unavailable(why)) => Err(unavailable(&why)),
        }
    }

    /// Take a ring token for `caller` (§9.9; 0028, *Limits and abuse*):
    /// `Err` with the seconds until there is one.
    pub(super) fn take_ring(&self, caller: &Actor) -> Result<(), CallError> {
        self.ring_limits
            .take(caller, Instant::now())
            .map_err(|retry_after_secs| CallError::TooManyRequests { retry_after_secs })
    }

    /// Whether `caller` has a ring token, without taking it: `Err` with
    /// the seconds until there is one.
    pub(super) fn peek_ring(&self, caller: &Actor) -> Result<(), CallError> {
        self.ring_limits
            .peek(caller, Instant::now())
            .map_err(|retry_after_secs| CallError::TooManyRequests { retry_after_secs })
    }

    /// Connection `conn` of `actor` authenticated: confirm it with `ack`
    /// (its `authenticated`) and send it a `call.ring` for each direct
    /// call ringing `actor` (§9.7: a device that connects mid-ring rings
    /// too). `false` when the connection is gone.
    ///
    /// Both happen under the book's lock, which every ring holds while it
    /// emits, and a direct call's events go to confirmed connections only
    /// ([`super::Audience::Actors`]). So a ring that started before the
    /// confirmation is sent here and was not sent by the emit, one that
    /// starts after it is sent by the emit and not here: each exactly once,
    /// and after `authenticated`.
    pub fn confirm_ringing(&self, conn: ConnId, actor: &Actor, ack: Arc<str>) -> bool {
        let Some(ws) = self.ws() else {
            return false;
        };
        let calls = self.book().lock();
        if !ws.registry().confirm(conn, ack) {
            return false;
        }
        for call in calls.rings_for(actor) {
            let event = Event::CallRing(CallEvent { call });
            self.send(&ws, conn, &event, None);
        }
        drop(calls);
        true
    }

    /// The direct call of `dm_id` as `actor` may read it (§9.2, §9.7 *Who
    /// is a participant*): only its caller and callee, `None` for anyone
    /// else and for a conversation with no call here.
    pub fn direct_call(&self, dm_id: &DmId, actor: &Actor) -> Option<Call> {
        self.book().lock().direct_call_for(dm_id, actor)
    }
}

/// A check that could not be made answers `service_unavailable`.
fn unavailable(why: &str) -> WsError {
    tracing::warn!(error = why, "a ring check could not be made");
    WsError::service_unavailable("the provider is unavailable; retry", 1)
}
