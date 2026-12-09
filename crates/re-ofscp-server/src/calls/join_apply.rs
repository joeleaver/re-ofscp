//! Applying an admitted `call.join` (§9.3, §9.6, §9.7): the plan made in
//! `join.rs` is committed here, after the caller's last check passed.

use ofscp_core::wire::{Call, CallParticipant, CallRole, CallScope, SessionId, Timestamp};
use ofscp_core::ws::{CallEvent, Event, ParticipantChange, ParticipantLeftReason};
use ofscp_core::{Actor, LocalId};

use super::call_limit::CallLimitAt;
use super::events::{Effect, RingOutcome};
use super::join::{Admission, ChannelAccess, Fresh, JoinFlags, JoinRequest, Joined, Step};
use super::policy::FreshIds;
use super::state::{Calls, Departure, LiveCall, Participation, Parties};

impl Calls {
    /// Commit `step` for `req`.
    pub(super) fn apply(
        &mut self,
        req: JoinRequest,
        step: Step,
        ids: FreshIds,
        now: Timestamp,
    ) -> Joined {
        let mut effects = Vec::new();
        let call_limit = channel_call_limit(&req.admission);
        let (call, session) = match step {
            Step::Resume(mut call, index) => {
                call.call_limit = call.call_limit.newest(call_limit);
                let session = Self::resume(&mut call, index, &req, &mut effects);
                (self.store(*call), session)
            }
            Step::Fresh(fresh) => {
                self.leave_elsewhere(&req.actor, fresh.call_id(), now, &mut effects);
                let call = match fresh {
                    Fresh::Swap(mut call, index) => {
                        call.call_limit = call.call_limit.newest(call_limit);
                        Self::swap(&mut call, index, &req, &ids.session, now, &mut effects);
                        self.store(*call)
                    }
                    Fresh::Enter(mut call) => {
                        call.call_limit = call.call_limit.newest(call_limit);
                        let role = CallRole::Participant;
                        Self::enter(&mut call, role, &req, &ids.session, now, &mut effects);
                        self.by_actor.insert(req.actor.clone(), call.id.clone());
                        self.store(*call)
                    }
                    Fresh::Answer(mut call) => {
                        Self::answer(&mut call, &req, &ids.session, now, &mut effects);
                        self.by_actor.insert(req.actor.clone(), call.id.clone());
                        self.store(*call)
                    }
                    Fresh::StartChannel(scope) => {
                        let (topology, caps) = self.policy.channel_topology();
                        let mut call =
                            LiveCall::new(&ids.call, scope, topology, caps, &req.actor, now);
                        call.call_limit = call_limit;
                        call.video = req.flags.video;
                        call.active_since = Some(now);
                        let role = CallRole::Participant;
                        call.participants.push(Self::newcomer(
                            &call,
                            role,
                            &req,
                            &ids.session,
                            now,
                        ));
                        effects.push(Self::started(&call));
                        let snapshot = call.snapshot();
                        self.insert_call(call);
                        snapshot
                    }
                    Fresh::Ring { dm_id, callee } => {
                        self.ring(dm_id, callee, &req, &ids, now, &mut effects)
                    }
                };
                (call, ids.session)
            }
        };
        if let CallScope::Channel { channel_id, .. } = &call.scope {
            effects.push(Effect::Covered {
                conn: req.conn,
                channel_id: channel_id.clone(),
            });
        }
        Joined {
            call,
            session,
            effects,
        }
    }

    /// Store a changed existing call back, returning its snapshot.
    fn store(&mut self, call: LiveCall) -> Call {
        let snapshot = call.snapshot();
        self.calls.insert(call.id.clone(), call);
        snapshot
    }

    /// End `actor`'s participation in any call other than `keep` with
    /// `switched`, as if it had sent `call.leave` (§9.3, *One call at a
    /// time*).
    fn leave_elsewhere(
        &mut self,
        actor: &Actor,
        keep: Option<&LocalId>,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) {
        let Some(old) = self.by_actor.get(actor).cloned() else {
            return;
        };
        if Some(&old) == keep {
            return;
        }
        if let Some(index) = self.calls.get(&old).and_then(|c| c.index_of_actor(actor)) {
            let departure = Departure::plain(ParticipantLeftReason::Switched);
            self.end_participation(&old, index, departure, now, effects);
        }
    }

    /// Rebind the participation at `index` to the joining connection,
    /// keeping its session, `joinedAt` and state (§9.3, *Reconnecting*).
    fn resume(
        call: &mut LiveCall,
        index: usize,
        req: &JoinRequest,
        effects: &mut Vec<Effect>,
    ) -> SessionId {
        let p = &mut call.participants[index];
        p.conn = req.conn;
        p.suspended = None;
        let wire = p.wire.clone();
        let session = wire.session.clone();
        effects.push(Effect::Emit {
            audience: call.audience(None),
            event: call.resumed_event(wire),
        });
        session
    }

    /// Replace the participation at `index` with a new session on the
    /// joining connection, in one step: `left` (`switched`), then `joined`
    /// (§9.3, *The same call*). Role and the mute and deafen flags carry
    /// over; `camera` starts as the join asks, counted without the old
    /// session's flags, and `screen` starts off. The call never ends here.
    fn swap(
        call: &mut LiveCall,
        index: usize,
        req: &JoinRequest,
        session: &SessionId,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) {
        let old = call.participants.remove(index);
        let extra = old.suspended.is_none().then_some(old.conn);
        effects.push(Effect::Emit {
            audience: call.audience(extra),
            event: call.participant_event(
                ParticipantChange::Left,
                old.wire.clone(),
                Some(ParticipantLeftReason::Switched),
                None,
                None,
            ),
        });
        let mut new = Self::newcomer(call, old.wire.role.clone(), req, session, now);
        new.wire.muted = old.wire.muted;
        new.wire.deafened = old.wire.deafened;
        new.wire.server_muted = old.wire.server_muted;
        new.wire.server_deafened = old.wire.server_deafened;
        Self::push_joined(call, new, effects);
    }

    /// Add the joiner to an existing call and announce it (§9.3).
    fn enter(
        call: &mut LiveCall,
        role: CallRole,
        req: &JoinRequest,
        session: &SessionId,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) {
        let new = Self::newcomer(call, role, req, session, now);
        Self::push_joined(call, new, effects);
    }

    /// The callee answers a ring: the call becomes `active` (§9.7,
    /// *Answering*).
    fn answer(
        call: &mut LiveCall,
        req: &JoinRequest,
        session: &SessionId,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) {
        call.active_since = Some(now);
        Self::enter(call, CallRole::Callee, req, session, now, effects);
        if let (Some(parties), CallScope::Direct { dm_id }) = (&call.direct, &call.scope) {
            effects.push(Effect::RingEnded {
                call: call.id.clone(),
                dm_id: dm_id.clone(),
                caller: parties.caller.clone(),
                callee: parties.callee.clone(),
                outcome: RingOutcome::Answered,
            });
        }
    }

    /// Start a direct call ringing `callee` (§9.7, *Ringing*):
    /// `call.started` to both parties, `call.ring` to the callee, and the
    /// ring timeout.
    fn ring(
        &mut self,
        dm_id: ofscp_core::DmId,
        callee: Actor,
        req: &JoinRequest,
        ids: &FreshIds,
        now: Timestamp,
        effects: &mut Vec<Effect>,
    ) -> Call {
        let (topology, caps) = self.policy.direct_topology();
        let scope = CallScope::Direct { dm_id };
        let mut call = LiveCall::new(&ids.call, scope, topology, caps, &req.actor, now);
        call.video = req.flags.video;
        let generation = self.next_generation();
        call.direct = Some(Parties {
            caller: req.actor.clone(),
            callee: callee.clone(),
            ring_generation: generation,
        });
        let caller = Self::newcomer(&call, CallRole::Caller, req, &ids.session, now);
        call.participants.push(caller);
        effects.push(Self::started(&call));
        let snapshot = call.snapshot();
        effects.push(Effect::Emit {
            audience: super::events::Audience::Actors(vec![callee.clone()]),
            event: Box::new(Event::CallRing(CallEvent {
                call: snapshot.clone(),
            })),
        });
        if let Some(after) = self.policy.ring() {
            if let CallScope::Direct { dm_id } = &call.scope {
                effects.push(Effect::RingStarted {
                    call: call.id.clone(),
                    dm_id: dm_id.clone(),
                    caller: req.actor.clone(),
                    callee: callee.clone(),
                    video: call.video.unwrap_or(false),
                    rings_for: after,
                });
            }
            effects.push(Effect::ScheduleRing {
                call: call.id.clone(),
                generation,
                after,
            });
        }
        self.insert_call(call);
        snapshot
    }

    /// A new participant for `call`, its `camera` admitted only within the
    /// video cap (§9.5, *Video caps*: a join never fails for it).
    fn newcomer(
        call: &LiveCall,
        role: CallRole,
        req: &JoinRequest,
        session: &SessionId,
        now: Timestamp,
    ) -> Participation {
        let JoinFlags {
            muted,
            deafened,
            camera,
            ..
        } = req.flags;
        let room = call.video_tracks_without(None) < call.caps.max_video_tracks;
        Participation {
            wire: CallParticipant {
                session: session.clone(),
                user: req.actor.clone(),
                role,
                joined_at: now,
                muted,
                deafened,
                camera: camera && room,
                screen: false,
                server_muted: false,
                server_deafened: false,
            },
            conn: req.conn,
            suspended: None,
        }
    }

    /// Append `new` (the latest `joinedAt`) and emit its `joined` (§9.3).
    fn push_joined(call: &mut LiveCall, new: Participation, effects: &mut Vec<Effect>) {
        let wire = new.wire.clone();
        call.participants.push(new);
        effects.push(Effect::Emit {
            audience: call.audience(None),
            event: call.participant_event(ParticipantChange::Joined, wire, None, None, None),
        });
    }
}

impl Fresh {
    /// The existing call this step joins, if any.
    fn call_id(&self) -> Option<&LocalId> {
        match self {
            Self::Swap(call, _) | Self::Enter(call) | Self::Answer(call) => Some(&call.id),
            Self::StartChannel(_) | Self::Ring { .. } => None,
        }
    }
}

/// The channel's `callLimit`, as the join's access check read it (and the
/// shell brought up to date: `LimitRead::resolve`).
fn channel_call_limit(admission: &Admission) -> CallLimitAt {
    match admission {
        Admission::Channel {
            access: ChannelAccess::Allowed { call_limit, .. },
            ..
        } => *call_limit,
        _ => CallLimitAt::default(),
    }
}
