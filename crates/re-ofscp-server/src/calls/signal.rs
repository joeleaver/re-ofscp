//! Where a `call.signal` goes (§9.4): the checks the host makes on the
//! sender and the addressee. The shell relays (or hands to the forwarding
//! unit) whatever this decides; the machine never reads the SDP.

use ofscp_core::wire::{CallParticipant, CallTopology, SessionId, SignalPeer};
use ofscp_core::{Actor, LocalId};

use super::error::CallError;
use super::state::Calls;
use crate::ws::ConnId;

/// Where an accepted `call.signal` goes. A signal is not acknowledged on
/// success (§9.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignalRoute {
    /// Deliver a `call.signal` event to this one connection, with `from`
    /// and `fromUser` set (mesh).
    Peer {
        /// The addressee's bound connection.
        conn: ConnId,
        /// The sender's session, the event's `from`.
        from: SessionId,
        /// The sender's actor, the event's `fromUser`.
        from_user: Actor,
    },
    /// Hand it to the host's forwarding unit (an `sfu` call addressed to
    /// `"sfu"`).
    Sfu {
        /// The sender as it stands now: its session, and the §9.5 state
        /// the forwarding unit enforces from here on.
        from: Box<CallParticipant>,
    },
    /// The addressee is suspended (§9.3): the signal is dropped, and the
    /// sender restarts negotiation when that peer resumes (§9.4).
    Dropped,
}

impl Calls {
    /// Route a `call.signal` from `actor` on `conn` to `to` in call `call`
    /// (§9.4). The sender must be a participant of the call bound to this
    /// connection, and `to` a participant of the same call other than the
    /// sender, or `"sfu"` in an `sfu` call and only there; anything else
    /// answers `not_found`.
    pub fn route_signal(
        &self,
        actor: &Actor,
        conn: ConnId,
        call: &LocalId,
        to: &SignalPeer,
    ) -> Result<SignalRoute, CallError> {
        let index = self
            .bound_index(actor, conn, call)
            .ok_or(CallError::NotFound)?;
        let live = self.calls.get(call).ok_or(CallError::NotFound)?;
        let sender = &live.participants[index];
        match to {
            SignalPeer::Sfu if live.topology == CallTopology::Sfu => Ok(SignalRoute::Sfu {
                from: Box::new(sender.wire.clone()),
            }),
            SignalPeer::Sfu => Err(CallError::NotFound),
            // In `sfu` the only peer is the host: a session address there
            // names no peer (§9.4, `to` "is a participant session id in
            // `mesh`").
            SignalPeer::Session(_) if live.topology == CallTopology::Sfu => {
                Err(CallError::NotFound)
            }
            SignalPeer::Session(session) => {
                let target = live.index_of(session).ok_or(CallError::NotFound)?;
                if target == index {
                    return Err(CallError::NotFound);
                }
                let peer = &live.participants[target];
                if peer.suspended.is_some() {
                    return Ok(SignalRoute::Dropped);
                }
                Ok(SignalRoute::Peer {
                    conn: peer.conn,
                    from: sender.wire.session.clone(),
                    from_user: sender.wire.user.clone(),
                })
            }
        }
    }

    /// The connection to deliver the forwarding unit's own signal to
    /// `session` of `call` on: its bound connection, while it is a
    /// participant of that `sfu` call and not suspended (§9.4: a suspended
    /// participant is sent no signal).
    pub fn sfu_addressee(&self, call: &LocalId, session: &SessionId) -> Option<ConnId> {
        let live = self.calls.get(call)?;
        if live.topology != CallTopology::Sfu {
            return None;
        }
        let peer = &live.participants[live.index_of(session)?];
        peer.suspended.is_none().then_some(peer.conn)
    }

    /// The session `actor` holds in call `call` through `conn`, if it is
    /// a live participant there: what the shell keys a signal's rate
    /// bucket on (0028, *Limits and abuse*).
    pub fn bound_session(&self, actor: &Actor, conn: ConnId, call: &LocalId) -> Option<SessionId> {
        let index = self.bound_index(actor, conn, call)?;
        let live = self.calls.get(call)?;
        Some(live.participants[index].wire.session.clone())
    }
}
