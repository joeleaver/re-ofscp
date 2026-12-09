//! `call.join` (§9.3): the refusal order, one call per actor, the
//! same-call swap, resume, starting a channel call and ringing a direct
//! one (§9.6, §9.7).

use ofscp_core::wire::{Call, CallScope, CallTopology, SessionId, Timestamp};
use ofscp_core::ws::CallJoin;
use ofscp_core::{Actor, DmId, LocalId};

use super::call_limit::CallLimitAt;
use super::error::CallError;
use super::events::Effect;
use super::policy::FreshIds;
use super::state::{Calls, LiveCall};
use crate::ws::ConnId;

/// A `call.join` as the machine sees it: the decoded command, with the
/// access checks the shell made for its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRequest {
    /// The authenticated actor.
    pub actor: Actor,
    /// The connection the join arrived on.
    pub conn: ConnId,
    /// The target and what the shell found about it.
    pub admission: Admission,
    /// The joiner's initial self state.
    pub flags: JoinFlags,
    /// The session to resume (§9.3, *Reconnecting*).
    pub resume: Option<SessionId>,
}

/// A join's target with the checks only the shell can make (§9.3 steps 2
/// and 3; §9.7, *Ringing*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// A `call` channel.
    Channel {
        /// The group.
        group_id: LocalId,
        /// The channel.
        channel_id: LocalId,
        /// What the channel checks found.
        access: ChannelAccess,
    },
    /// A conversation's direct call.
    Direct {
        /// The conversation.
        dm_id: DmId,
        /// What the §9.7 ring check found. Read only when the
        /// conversation has no call here; with a call, its caller and
        /// callee are the participants and the check does not apply.
        ring: RingCheck,
    },
}

/// The §9.7 ring check of a direct-call join, made by the shell as for a
/// DM delivery (§7.4 *Sending*, §6.8, §6.9) when the conversation has no
/// call on this host. The first failure is the variant, in §9.3's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingCheck {
    /// The shell found the conversation's call when it read the join, with
    /// the joiner one of its two parties, so it made no check: the join
    /// answers that call. Anyone else is always checked. If the call is gone
    /// by the time the machine runs, the shell makes the check after all
    /// (`commands.rs`); a machine handed this with no call answers
    /// `not_found`.
    Unchecked,
    /// `to` names no local user other than the caller with whom the
    /// caller derives the `dmId`, or with `to` absent no such user is
    /// found: `not_found` (§9.3 step 2).
    Unknown,
    /// The callee's block, a declined conversation or their DM settings
    /// refuse the caller's DMs: `dm_refused` (§9.3 step 3). One answer
    /// whichever rule refused, so a block cannot be told apart (§6.8).
    Refused,
    /// The caller's DMs reach the callee only as message requests, which
    /// may not ring: `dm_request_pending` (§9.3 step 3, §9.7 *Who may
    /// ring*).
    Pending,
    /// The caller may ring this local user.
    Callee(Actor),
}

/// The channel checks of §9.3 steps 2 and 3, made by the shell in that
/// order; the first failure is the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelAccess {
    /// The channel does not exist or the actor cannot read it (§11.3):
    /// `not_found`.
    Unreadable,
    /// The channel is not of type `call`: `bad_request`.
    NotCallChannel,
    /// The actor lacks `call:join` (§9.6): `forbidden`.
    NoJoin,
    /// The actor may join.
    Allowed {
        /// The actor holds `call:move`, so may join past `callLimit`
        /// (§9.6).
        exceed_call_limit: bool,
        /// The channel's `callLimit`, as of the revision read.
        call_limit: CallLimitAt,
    },
}

/// A joiner's initial self state (§9.3), each `false` when absent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JoinFlags {
    /// Join muted.
    pub muted: bool,
    /// Join deafened; a deafened joiner is also muted.
    pub deafened: bool,
    /// Join with the camera on, if the video cap allows (§9.5).
    pub camera: bool,
    /// The video hint, read only when the join starts a call (§9.2).
    pub video: Option<bool>,
}

impl From<&CallJoin> for JoinFlags {
    fn from(join: &CallJoin) -> Self {
        Self {
            muted: join.muted.unwrap_or(false),
            deafened: join.deafened.unwrap_or(false),
            camera: join.camera.unwrap_or(false),
            video: join.video,
        }
    }
}

/// A join that passed every check the machine makes, as the caller's last
/// check sees it (§9.3 step 5's rate limits, 0028's capacity refusals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPlan {
    /// The call's topology (the one it will start with, for a new call).
    pub topology: CallTopology,
    /// What the join will do.
    pub kind: JoinKind,
    /// The call it joins; `None` when it starts one.
    pub call: Option<LocalId>,
}

/// What an admitted join does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinKind {
    /// Starts a channel call.
    Start,
    /// Starts a direct call ringing `callee` (§9.7).
    Ring {
        /// Who it rings.
        callee: Actor,
    },
    /// Adds the actor to a channel call.
    Enter,
    /// The callee answers a ring.
    Answer,
    /// Replaces the actor's participation in the same call (§9.3).
    Swap,
    /// Rebinds the actor's own participation (§9.3, *Reconnecting*).
    Resume,
}

/// An admitted join: the `call.joined` the shell answers with (adding the
/// session's `iceServers`), and the effects to apply first.
#[derive(Debug, Clone, PartialEq)]
pub struct Joined {
    /// The call as it now stands, the joiner included.
    pub call: Call,
    /// The joiner's session.
    pub session: SessionId,
    /// The events and timers the join caused, in order.
    pub effects: Vec<Effect>,
}

/// Where an admitted join goes. A step on an existing call carries a copy
/// of it, which [`Calls::apply`] changes and stores back, so applying never
/// looks a planned call up again.
pub(super) enum Step {
    /// Rebind the actor's own participation at this index of the call.
    Resume(Box<LiveCall>, usize),
    /// Anything that creates a new participation.
    Fresh(Fresh),
}

/// A join that creates a new participation.
pub(super) enum Fresh {
    /// Replace the actor's participation at this index, same call.
    Swap(Box<LiveCall>, usize),
    /// Add the actor to this channel call.
    Enter(Box<LiveCall>),
    /// The callee answers this ringing call.
    Answer(Box<LiveCall>),
    /// Start a channel call.
    StartChannel(CallScope),
    /// Start a direct call ringing `callee`.
    Ring { dm_id: DmId, callee: Actor },
}

impl Calls {
    /// Decide a `call.join` (§9.3). The checks run in the spec's order:
    /// `bad_request` (the flags; the decoder has already checked the
    /// shape), `not_found`, `bad_request` for a non-`call` channel,
    /// `forbidden` (from `admission`), `call_full`; then `last_check`,
    /// where the caller applies its rate limits and capacity refusals. The
    /// first failure is returned and nothing changes.
    pub fn join(
        &mut self,
        req: JoinRequest,
        ids: FreshIds,
        now: Timestamp,
        last_check: impl FnOnce(&JoinPlan) -> Result<(), CallError>,
    ) -> Result<Joined, CallError> {
        let (step, topology) = self.plan(&req)?;
        last_check(&Self::describe(&step, topology))?;
        Ok(self.apply(req, step, ids, now))
    }

    /// The step an admitted join takes, with its call's topology.
    fn plan(&self, req: &JoinRequest) -> Result<(Step, CallTopology), CallError> {
        if req.flags.deafened && !req.flags.muted {
            return Err(CallError::BadRequest);
        }
        match &req.admission {
            Admission::Channel {
                group_id,
                channel_id,
                access,
            } => {
                let (exceed, call_limit) = match *access {
                    ChannelAccess::Unreadable => return Err(CallError::NotFound),
                    ChannelAccess::NotCallChannel => return Err(CallError::BadRequest),
                    ChannelAccess::NoJoin => return Err(CallError::Forbidden),
                    ChannelAccess::Allowed {
                        exceed_call_limit,
                        call_limit,
                    } => (exceed_call_limit, call_limit),
                };
                let scope = CallScope::Channel {
                    group_id: group_id.clone(),
                    channel_id: channel_id.clone(),
                };
                let Some(call) = self.live_for(&scope) else {
                    let topology = self.policy.channel_topology().0;
                    return Ok((Step::Fresh(Fresh::StartChannel(scope)), topology));
                };
                if let Some(step) = Self::rejoin(call, req) {
                    return Ok((step, call.topology.clone()));
                }
                // §9.3 step 4: the topology's cap binds everyone; the
                // channel's `callLimit` binds all but `call:move` holders
                // (§9.6).
                let count = call.count_without(&req.actor);
                // A newer limit than the one read (a `PATCH` since) binds.
                let limit = call.call_limit.newest(call_limit).limit;
                let over_limit = limit.is_some_and(|l| count >= l.get()) && !exceed;
                if count >= call.caps.max_participants || over_limit {
                    return Err(CallError::CallFull);
                }
                Ok((
                    Step::Fresh(Fresh::Enter(Box::new(call.clone()))),
                    call.topology.clone(),
                ))
            }
            Admission::Direct { dm_id, ring } => {
                if !self.policy.direct_calls() {
                    // §9.1: no direct calls here answers as an unknown DM.
                    return Err(CallError::NotFound);
                }
                let scope = CallScope::Direct {
                    dm_id: dm_id.clone(),
                };
                if let Some(call) = self.live_for(&scope) {
                    let Some(parties) = &call.direct else {
                        return Err(CallError::NotFound);
                    };
                    // §9.7, *Who is a participant*: exactly the caller and
                    // the callee.
                    if req.actor != parties.caller && req.actor != parties.callee {
                        return Err(CallError::NotFound);
                    }
                    if let Some(step) = Self::rejoin(call, req) {
                        return Ok((step, call.topology.clone()));
                    }
                    // The only party a live direct call can lack is the
                    // callee of a ring: a caller who leaves a ring ends it,
                    // and either party leaving an active call ends it.
                    return if call.is_ringing() && req.actor == parties.callee {
                        Ok((
                            Step::Fresh(Fresh::Answer(Box::new(call.clone()))),
                            call.topology.clone(),
                        ))
                    } else {
                        Err(CallError::NotFound)
                    };
                }
                match ring {
                    RingCheck::Callee(callee)
                        if *callee != req.actor && DmId::derive(&req.actor, callee) == *dm_id =>
                    {
                        let ring = Fresh::Ring {
                            dm_id: dm_id.clone(),
                            callee: callee.clone(),
                        };
                        Ok((Step::Fresh(ring), self.policy.direct_topology().0))
                    }
                    RingCheck::Refused => Err(CallError::DmRefused),
                    RingCheck::Pending => Err(CallError::DmRequestPending),
                    RingCheck::Unchecked | RingCheck::Unknown | RingCheck::Callee(_) => {
                        Err(CallError::NotFound)
                    }
                }
            }
        }
    }

    /// A join by an actor already in `call`: a usable `resume` rebinds its
    /// participation, anything else swaps it (§9.3). Neither is ever
    /// refused as full: the count leaves the actor's own participation
    /// out, and §9.3 says a participant switching devices or reconnecting
    /// is never refused, even after `callLimit` was lowered beneath the
    /// others (§9.6, *Lowering `callLimit` removes no one*).
    fn rejoin(call: &LiveCall, req: &JoinRequest) -> Option<Step> {
        let own = call.index_of_actor(&req.actor)?;
        let resumes = req
            .resume
            .as_ref()
            .is_some_and(|s| call.participants[own].wire.session == *s);
        Some(if resumes {
            Step::Resume(Box::new(call.clone()), own)
        } else {
            Step::Fresh(Fresh::Swap(Box::new(call.clone()), own))
        })
    }

    fn describe(step: &Step, topology: CallTopology) -> JoinPlan {
        let kind = match step {
            Step::Resume(..) => JoinKind::Resume,
            Step::Fresh(Fresh::Swap(..)) => JoinKind::Swap,
            Step::Fresh(Fresh::Enter(_)) => JoinKind::Enter,
            Step::Fresh(Fresh::Answer(_)) => JoinKind::Answer,
            Step::Fresh(Fresh::StartChannel(_)) => JoinKind::Start,
            Step::Fresh(Fresh::Ring { callee, .. }) => JoinKind::Ring {
                callee: callee.clone(),
            },
        };
        let call = match step {
            Step::Resume(c, _)
            | Step::Fresh(Fresh::Swap(c, _) | Fresh::Enter(c) | Fresh::Answer(c)) => {
                Some(c.id.clone())
            }
            Step::Fresh(Fresh::StartChannel(_) | Fresh::Ring { .. }) => None,
        };
        JoinPlan {
            topology,
            kind,
            call,
        }
    }
}
