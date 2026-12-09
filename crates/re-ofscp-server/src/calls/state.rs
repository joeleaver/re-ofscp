//! The machine's state: the live calls, their participations, and the
//! steps every operation shares: ending a participation and ending a call
//! (§9.3, §9.8).

use std::collections::HashMap;

use ofscp_core::wire::{
    Call, CallLimits, CallParticipant, CallScope, CallScopeIds, CallState, CallSummary,
    CallSummaryParticipant, CallTopology, SessionId, Timestamp, TopologyCaps,
};
use ofscp_core::ws::{
    CallEndReason, CallEnded, CallEvent, CallParticipantEvent, Event, ParticipantChange,
    ParticipantLeftReason,
};
use ofscp_core::{Actor, LocalId};

use super::call_limit::CallLimitAt;
use super::events::{Audience, Effect, RingOutcome};
use super::policy::Policy;
use crate::ws::ConnId;

/// Every live call on this host, keyed by id, with the indexes the rules
/// need: one call per scope (§9.6, §9.7) and one participation per actor
/// (§9.3, *One call at a time*).
#[derive(Debug)]
pub struct Calls {
    pub(super) policy: Policy,
    pub(super) calls: HashMap<LocalId, LiveCall>,
    pub(super) by_scope: HashMap<CallScope, LocalId>,
    /// The call each actor takes part in. Keyed by the full `(handle,
    /// domain)` actor, never a bare handle (security requirement 1).
    pub(super) by_actor: HashMap<Actor, LocalId>,
    pub(super) generation: u64,
}

/// One live call (§9.2).
#[derive(Debug, Clone)]
pub(super) struct LiveCall {
    pub id: LocalId,
    pub scope: CallScope,
    /// Fixed for the call's life (§9.2).
    pub topology: CallTopology,
    /// The topology's caps, from the policy when the call started.
    pub caps: TopologyCaps,
    /// A channel call's `callLimit`, from the newest channel revision
    /// reported to it (§9.6; `call_limit.rs`).
    pub call_limit: CallLimitAt,
    pub video: Option<bool>,
    pub started_by: Actor,
    pub started_at: Timestamp,
    /// When the call became `active`: its start for a channel call, the
    /// answer for a direct call; `None` while a direct call rings.
    pub active_since: Option<Timestamp>,
    /// A direct call's parties (§9.7).
    pub direct: Option<Parties>,
    /// In `joinedAt` order (§9.2).
    pub participants: Vec<Participation>,
}

/// A direct call's two participants and its ring (§9.7).
#[derive(Debug, Clone)]
pub(super) struct Parties {
    pub caller: Actor,
    pub callee: Actor,
    /// The ring timer's generation.
    pub ring_generation: u64,
}

/// One participation (§9.3, §9.5).
#[derive(Debug, Clone)]
pub(super) struct Participation {
    /// The participant as the call object shows it.
    pub wire: CallParticipant,
    /// The connection it is bound to (the last one, while suspended).
    pub conn: ConnId,
    /// Set while its connection is gone (§9.3, *Disconnects*).
    pub suspended: Option<Suspension>,
}

/// A suspended participation's grace (§9.3).
#[derive(Debug, Clone, Copy)]
pub(super) struct Suspension {
    /// The grace timer this suspension issued: a timer carrying any other
    /// generation is stale.
    pub generation: u64,
}

impl Participation {
    /// Whether this participation is bound to `conn` and live there.
    pub fn bound_to(&self, conn: ConnId) -> bool {
        self.suspended.is_none() && self.conn == conn
    }

    /// Camera and screen flags it holds (§9.5).
    pub fn video_tracks(&self) -> u32 {
        u32::from(self.wire.camera) + u32::from(self.wire.screen)
    }
}

impl LiveCall {
    /// A call with no participants yet, started by `started_by` at `now`:
    /// still ringing until `active_since` is set.
    pub fn new(
        id: &LocalId,
        scope: CallScope,
        topology: CallTopology,
        caps: TopologyCaps,
        started_by: &Actor,
        now: Timestamp,
    ) -> Self {
        Self {
            id: id.clone(),
            scope,
            topology,
            caps,
            call_limit: CallLimitAt::default(),
            video: None,
            started_by: started_by.clone(),
            started_at: now,
            active_since: None,
            direct: None,
            participants: Vec::new(),
        }
    }

    /// `ringing` while a direct call waits for its callee, else `active`.
    pub fn state(&self) -> CallState {
        if self.active_since.is_some() {
            CallState::Active
        } else {
            CallState::Ringing
        }
    }

    /// Whether this is a direct call still ringing.
    pub fn is_ringing(&self) -> bool {
        self.active_since.is_none()
    }

    /// The limits the call object reports (§9.2): the topology's caps, with
    /// a lower `maxParticipants` when the channel's `callLimit` is lower.
    pub fn limits(&self) -> CallLimits {
        let max_participants = match self.call_limit.limit {
            Some(limit) => self.caps.max_participants.min(limit.get()),
            None => self.caps.max_participants,
        };
        CallLimits {
            max_participants,
            max_video_tracks: self.caps.max_video_tracks,
        }
    }

    /// The call object (§9.2).
    pub fn snapshot(&self) -> Call {
        Call {
            id: self.id.clone(),
            scope: self.scope.clone(),
            state: self.state(),
            topology: self.topology.clone(),
            video: self.video,
            started_by: self.started_by.clone(),
            started_at: self.started_at,
            limits: self.limits(),
            participants: self.participants.iter().map(|p| p.wire.clone()).collect(),
            metadata: Vec::new(),
        }
    }

    /// The scope ids its events carry (§9.8).
    pub fn scope_ids(&self) -> CallScopeIds {
        CallScopeIds::from(&self.scope)
    }

    /// The index of `session`.
    pub fn index_of(&self, session: &SessionId) -> Option<usize> {
        self.participants
            .iter()
            .position(|p| &p.wire.session == session)
    }

    /// The index of `actor`'s participation.
    pub fn index_of_actor(&self, actor: &Actor) -> Option<usize> {
        self.participants.iter().position(|p| &p.wire.user == actor)
    }

    /// Participants other than `actor` (§9.3 step 4's count).
    pub fn count_without(&self, actor: &Actor) -> u32 {
        let others = self
            .participants
            .iter()
            .filter(|p| &p.wire.user != actor)
            .count();
        u32::try_from(others).unwrap_or(u32::MAX)
    }

    /// Camera and screen flags set across the call, leaving out the
    /// participation at `skip` (§9.5).
    pub fn video_tracks_without(&self, skip: Option<usize>) -> u32 {
        self.participants
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != skip)
            .map(|(_, p)| p.video_tracks())
            .sum()
    }

    /// Who hears this call's events (§9.8), with `extra` (a participant
    /// that just left, still owed its own `left`) added to a channel
    /// call's connections. Suspended participants have no connection.
    pub fn audience(&self, extra: Option<ConnId>) -> Audience {
        match (&self.scope, &self.direct) {
            (_, Some(parties)) => {
                Audience::Actors(vec![parties.caller.clone(), parties.callee.clone()])
            }
            (
                CallScope::Channel {
                    group_id,
                    channel_id,
                },
                None,
            ) => {
                let mut participants: Vec<ConnId> = self
                    .participants
                    .iter()
                    .filter(|p| p.suspended.is_none())
                    .map(|p| p.conn)
                    .collect();
                participants.extend(extra);
                participants.sort_unstable();
                participants.dedup();
                Audience::Channel {
                    group_id: group_id.clone(),
                    channel_id: channel_id.clone(),
                    participants,
                }
            }
            // A direct scope always has its parties; an empty audience
            // would be the safe answer if it ever did not.
            (CallScope::Direct { .. }, None) => Audience::Actors(Vec::new()),
        }
    }

    /// A `call.participant` event for this call (§9.8).
    pub fn participant_event(
        &self,
        state: ParticipantChange,
        participant: CallParticipant,
        reason: Option<ParticipantLeftReason>,
        moved_to: Option<LocalId>,
        by: Option<Actor>,
    ) -> Box<Event> {
        Box::new(Event::CallParticipant(CallParticipantEvent {
            call_id: self.id.clone(),
            scope: self.scope_ids(),
            state,
            participant,
            reason,
            moved_to,
            by,
            resumed: false,
        }))
    }

    /// The `call.participant` `updated` a resume emits, with `resumed:
    /// true` (§9.3, *Reconnecting*; lost-conn/ofscp#74).
    pub fn resumed_event(&self, participant: CallParticipant) -> Box<Event> {
        Box::new(Event::CallParticipant(CallParticipantEvent {
            call_id: self.id.clone(),
            scope: self.scope_ids(),
            state: ParticipantChange::Updated,
            participant,
            reason: None,
            moved_to: None,
            by: None,
            resumed: true,
        }))
    }

    /// Whole seconds the call has been `active`, absent if it never was
    /// (§9.8 `duration`).
    pub fn duration(&self, now: Timestamp) -> Option<u64> {
        self.active_since
            .map(|since| u64::try_from(now.duration_since(since).as_secs()).unwrap_or(0))
    }
}

/// Why a participation is ending, with what its `left` event carries.
#[derive(Debug, Clone)]
pub(super) struct Departure {
    pub reason: ParticipantLeftReason,
    pub by: Option<Actor>,
    pub moved_to: Option<LocalId>,
}

impl Departure {
    /// A departure with no moderator.
    pub fn plain(reason: ParticipantLeftReason) -> Self {
        Self {
            reason,
            by: None,
            moved_to: None,
        }
    }
}

impl Calls {
    /// An empty machine with `policy`.
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            calls: HashMap::new(),
            by_scope: HashMap::new(),
            by_actor: HashMap::new(),
            generation: 0,
        }
    }

    /// The machine's policy.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// A call's snapshot by id (§9.2).
    pub fn call(&self, id: &LocalId) -> Option<Call> {
        self.calls.get(id).map(LiveCall::snapshot)
    }

    /// The snapshot of the call in `scope`, if it has one (§9.2, *Reading
    /// a call*). A channel with none reads as `{ "state": "inactive" }`,
    /// which [`Calls::summary`] and the route build from `None`.
    pub fn call_for(&self, scope: &CallScope) -> Option<Call> {
        self.live_for(scope).map(LiveCall::snapshot)
    }

    /// A `call` channel's summary (§9.6): `inactive` with no call, else the
    /// call's id, start and participants.
    pub fn summary(&self, group_id: &LocalId, channel_id: &LocalId) -> CallSummary {
        let scope = CallScope::Channel {
            group_id: group_id.clone(),
            channel_id: channel_id.clone(),
        };
        let Some(call) = self.live_for(&scope) else {
            return CallSummary::inactive();
        };
        CallSummary {
            state: call.state(),
            id: Some(call.id.clone()),
            started_at: Some(call.started_at),
            participants: Some(
                call.participants
                    .iter()
                    .map(|p| CallSummaryParticipant {
                        user: p.wire.user.clone(),
                        muted: p.wire.muted,
                        deafened: p.wire.deafened,
                        camera: p.wire.camera,
                        screen: p.wire.screen,
                    })
                    .collect(),
            ),
        }
    }

    /// The call `actor` takes part in on this host, and its session.
    pub fn participation(&self, actor: &Actor) -> Option<(LocalId, SessionId)> {
        let id = self.by_actor.get(actor)?;
        let call = self.calls.get(id)?;
        let index = call.index_of_actor(actor)?;
        Some((id.clone(), call.participants[index].wire.session.clone()))
    }

    /// The connections bound to `call`'s live participations (suspended
    /// ones have none): those its channel events reach directly, whether
    /// or not they subscribe (0028, *Audience*).
    pub fn bound_conns(&self, call: &LocalId) -> Vec<ConnId> {
        self.calls.get(call).map_or_else(Vec::new, |c| {
            c.participants
                .iter()
                .filter(|p| p.suspended.is_none())
                .map(|p| p.conn)
                .collect()
        })
    }

    /// The direct calls ringing `callee`, for the `call.ring` a connection
    /// gets when it authenticates mid-ring (§9.7).
    pub fn rings_for(&self, callee: &Actor) -> Vec<Call> {
        let mut rings: Vec<&LiveCall> = self
            .calls
            .values()
            .filter(|c| c.is_ringing() && c.direct.as_ref().is_some_and(|d| &d.callee == callee))
            .collect();
        rings.sort_by(|a, b| a.started_at.cmp(&b.started_at).then(a.id.cmp(&b.id)));
        rings.into_iter().map(LiveCall::snapshot).collect()
    }

    /// Every participant of `group_id`'s channel calls, with its channel
    /// and session: what the shell re-checks when the group's access
    /// changes (0028, *Access*). The session names the participation the
    /// re-check read, so it ends that one and no newer one.
    pub fn channel_participants(&self, group_id: &LocalId) -> Vec<(LocalId, Actor, SessionId)> {
        let mut out: Vec<(LocalId, Actor, SessionId)> = self
            .calls
            .values()
            .filter_map(|c| match &c.scope {
                CallScope::Channel {
                    group_id: g,
                    channel_id,
                } if g == group_id => Some((channel_id, &c.participants)),
                _ => None,
            })
            .flat_map(|(channel_id, ps)| {
                ps.iter().map(move |p| {
                    (
                        channel_id.clone(),
                        p.wire.user.clone(),
                        p.wire.session.clone(),
                    )
                })
            })
            .collect();
        out.sort();
        out
    }

    /// Every group with a channel call, for a full access sweep (0028,
    /// *Access*).
    pub fn groups_with_calls(&self) -> Vec<LocalId> {
        let mut out: Vec<LocalId> = self
            .by_scope
            .keys()
            .filter_map(|scope| match scope {
                CallScope::Channel { group_id, .. } => Some(group_id.clone()),
                CallScope::Direct { .. } => None,
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Record a channel's `callLimit` as written in a channel revision
    /// (§9.6, `PATCH` on the channel). A revision older than the call's is
    /// ignored. Lowering it removes no one; the call's `limits` report it
    /// from now on, and it applies to later joins.
    pub fn set_call_limit(&mut self, group_id: &LocalId, channel_id: &LocalId, at: CallLimitAt) {
        let scope = CallScope::Channel {
            group_id: group_id.clone(),
            channel_id: channel_id.clone(),
        };
        if let Some(id) = self.by_scope.get(&scope)
            && let Some(call) = self.calls.get_mut(id)
        {
            call.call_limit = call.call_limit.newest(at);
        }
    }

    pub(super) fn live_for(&self, scope: &CallScope) -> Option<&LiveCall> {
        self.by_scope.get(scope).and_then(|id| self.calls.get(id))
    }

    /// A fresh timer generation.
    pub(super) fn next_generation(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    /// Add a new call, indexing its scope and its participants.
    pub(super) fn insert_call(&mut self, call: LiveCall) {
        for p in &call.participants {
            self.by_actor.insert(p.wire.user.clone(), call.id.clone());
        }
        self.by_scope.insert(call.scope.clone(), call.id.clone());
        self.calls.insert(call.id.clone(), call);
    }

    /// End the participation at `index` of call `id`: emit its `left`, then
    /// end the call when the rules say so (§9.3, *When the last participant
    /// leaves*; §9.7, *Ending a ring*).
    pub(super) fn end_participation(
        &mut self,
        id: &LocalId,
        index: usize,
        departure: Departure,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) {
        let Some(call) = self.calls.get_mut(id) else {
            return;
        };
        if index >= call.participants.len() {
            return;
        }
        let gone = call.participants.remove(index);
        self.by_actor.remove(&gone.wire.user);
        let extra = gone.suspended.is_none().then_some(gone.conn);
        effects.push(Effect::Emit {
            audience: call.audience(extra),
            event: call.participant_event(
                ParticipantChange::Left,
                gone.wire.clone(),
                Some(departure.reason),
                departure.moved_to,
                departure.by,
            ),
        });
        let ending = match (&call.direct, call.is_ringing()) {
            (None, _) if call.participants.is_empty() => Some((CallEndReason::Empty, None)),
            (None, _) => None,
            (Some(_), true) => Some((CallEndReason::Cancelled, None)),
            (Some(_), false) => Some((CallEndReason::Left, Some(gone.wire.user))),
        };
        if let Some((reason, ended_by)) = ending {
            let id = id.clone();
            self.finish_call(&id, reason, ended_by, now, effects);
        }
    }

    /// End call `id` for everyone: a `left` with `reason: "ended"` for each
    /// remaining participant, then `call.ended` (§9.8), then a direct
    /// call's ring outcome.
    pub(super) fn finish_call(
        &mut self,
        id: &LocalId,
        reason: CallEndReason,
        ended_by: Option<Actor>,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) {
        let Some(call) = self.calls.remove(id) else {
            return;
        };
        self.by_scope.remove(&call.scope);
        let audience = call.audience(None);
        for p in &call.participants {
            self.by_actor.remove(&p.wire.user);
            effects.push(Effect::Emit {
                audience: audience.clone(),
                event: call.participant_event(
                    ParticipantChange::Left,
                    p.wire.clone(),
                    Some(ParticipantLeftReason::Ended),
                    None,
                    None,
                ),
            });
        }
        effects.push(Effect::Emit {
            audience,
            event: Box::new(Event::CallEnded(CallEnded {
                call_id: call.id.clone(),
                scope: call.scope_ids(),
                ended_at: now,
                reason: reason.clone(),
                ended_by,
                duration: call.duration(now),
            })),
        });
        let outcome = match reason {
            CallEndReason::Declined => Some(RingOutcome::Declined),
            CallEndReason::Cancelled => Some(RingOutcome::Cancelled),
            CallEndReason::Missed => Some(RingOutcome::Missed),
            _ => None,
        };
        if let (Some(outcome), Some(parties), CallScope::Direct { dm_id }) =
            (outcome, &call.direct, &call.scope)
        {
            effects.push(Effect::RingEnded {
                call: call.id.clone(),
                dm_id: dm_id.clone(),
                caller: parties.caller.clone(),
                callee: parties.callee.clone(),
                outcome,
            });
        }
    }

    /// The `call.started` effect for a call just created (§9.8).
    pub(super) fn started(call: &LiveCall) -> Effect {
        Effect::Emit {
            audience: call.audience(None),
            event: Box::new(Event::CallStarted(CallEvent {
                call: call.snapshot(),
            })),
        }
    }
}
