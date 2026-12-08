//! Channel-call moderation (§9.6): server mute and deafen, remove, move,
//! and ending the call; and a deleted `call` channel (§5.5).
//!
//! Every permission check (the `call:*` actions, their `moderate`
//! fallback, the subset rule and the owner rule) is the caller's: by the
//! time a step reaches the machine the moderator is allowed. The machine
//! answers what only the live state can: whether the channel has a call,
//! whether the target is in it, room, and whether it is suspended.

use ofscp_core::wire::{CallParticipant, CallRole, CallScope, Timestamp};
use ofscp_core::ws::{CallEndReason, ParticipantChange, ParticipantLeftReason};
use ofscp_core::{Actor, LocalId};

use super::call_limit::CallLimitAt;
use super::error::CallError;
use super::events::Effect;
use super::policy::FreshIds;
use super::session::Updated;
use super::state::{Calls, Departure, LiveCall, Participation};

/// A `PATCH …/call/participants/{userRef}` body (§9.6): each flag set or
/// lifted when present, unchanged when absent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerFlags {
    /// `serverMuted`.
    pub server_muted: Option<bool>,
    /// `serverDeafened`.
    pub server_deafened: Option<bool>,
}

/// What the caller found about a move's target channel (§9.6), in the
/// route's order; the first failure is the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveTarget {
    /// The target does not exist in the group, or is not a `call`
    /// channel: `400`.
    NotCallChannel,
    /// The participant cannot read the target or lacks `call:join` there:
    /// `403`.
    Denied,
    /// The participant may be moved there.
    Allowed {
        /// The target's `callLimit` as of the revision read, which a move
        /// does not check but the target's call reports (§9.2 `limits`).
        call_limit: CallLimitAt,
    },
}

/// A `POST …/call/participants/{userRef}/move` (§9.6) as the machine
/// sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveRequest {
    /// The group.
    pub group_id: LocalId,
    /// The channel whose call the participant is in.
    pub channel_id: LocalId,
    /// The participant (`{userRef}`).
    pub target: Actor,
    /// The target channel (`channelId` of the body).
    pub to_channel: LocalId,
    /// What the caller found about the target channel.
    pub to: MoveTarget,
    /// The moderator.
    pub by: Actor,
}

/// A completed move: the route's response, with the effects to apply.
#[derive(Debug, Clone, PartialEq)]
pub struct MoveOutcome {
    /// The participant as it is in the target's call.
    pub participant: CallParticipant,
    /// The events, ending with the `call.moved` to the moved connection.
    pub effects: Vec<Effect>,
}

impl Calls {
    /// The channel call in `group_id`/`channel_id` and the index of
    /// `target`'s participation in it, or `not_found` (§9.6: a channel with
    /// no call, and a `{userRef}` that is not a participant, answer 404).
    fn moderated(
        &self,
        group_id: &LocalId,
        channel_id: &LocalId,
        target: &Actor,
    ) -> Result<(LocalId, usize), CallError> {
        let call = self
            .live_for(&channel_scope(group_id, channel_id))
            .ok_or(CallError::NotFound)?;
        let index = call.index_of_actor(target).ok_or(CallError::NotFound)?;
        Ok((call.id.clone(), index))
    }

    /// Server mute or deafen a participant, or lift it (§9.6). Emits
    /// `call.participant` `updated` with `by` when a flag changed; a body
    /// that changes nothing emits nothing, as for `call.update` (§9.5).
    /// The two flags are independent: a server-deafened participant is
    /// *treated* as server-muted (§9.5), which the shell's enforcement
    /// reads, but its `serverMuted` is not set for it.
    pub fn set_server_flags(
        &mut self,
        group_id: &LocalId,
        channel_id: &LocalId,
        target: &Actor,
        flags: ServerFlags,
        by: &Actor,
    ) -> Result<Updated, CallError> {
        let (id, index) = self.moderated(group_id, channel_id, target)?;
        let call = self.calls.get_mut(&id).ok_or(CallError::NotFound)?;
        let p = &mut call.participants[index].wire;
        let muted = flags.server_muted.unwrap_or(p.server_muted);
        let deafened = flags.server_deafened.unwrap_or(p.server_deafened);
        let changed = (p.server_muted, p.server_deafened) != (muted, deafened);
        p.server_muted = muted;
        p.server_deafened = deafened;
        let participant = p.clone();
        let effects = if changed {
            vec![Effect::Emit {
                audience: call.audience(None),
                event: call.participant_event(
                    ParticipantChange::Updated,
                    participant.clone(),
                    None,
                    None,
                    Some(by.clone()),
                ),
            }]
        } else {
            Vec::new()
        };
        Ok(Updated {
            participant,
            effects,
        })
    }

    /// Remove a participant (§9.6): its participation ends `removed` with
    /// `by`, which ends the call `empty` if it was the last. Not a ban.
    pub fn remove(
        &mut self,
        group_id: &LocalId,
        channel_id: &LocalId,
        target: &Actor,
        by: &Actor,
        now: Timestamp,
    ) -> Result<Vec<Effect>, CallError> {
        let (id, index) = self.moderated(group_id, channel_id, target)?;
        let mut effects = Vec::new();
        let departure = Departure {
            reason: ParticipantLeftReason::Removed,
            by: Some(by.clone()),
            moved_to: None,
        };
        self.end_participation(&id, index, departure, now, &mut effects);
        Ok(effects)
    }

    /// Move a participant to another `call` channel of the same group
    /// (§9.6). Checked in the route's order: `not_found` (no call, not a
    /// participant), then `target` (`bad_request`, `forbidden`), then room
    /// under the topology's `maxParticipants` only (`call_full`; `callLimit`
    /// does not apply), then `conflict` for a suspended participant, which
    /// has no connection to move. A refusal changes nothing.
    ///
    /// The old participation ends `moved` with `movedTo` and `by`; the
    /// participant joins the target's call (starting one, with
    /// `call.started`, if it has none) on the same connection with
    /// `ids.session`, keeping `muted` and `deafened`; `camera` and `screen`
    /// are admitted within the target's video cap (§9.5), and the server
    /// flags start `false` because they last for the participation (§9.6).
    /// Last comes the `call.moved` to its connection.
    pub fn move_participant(
        &mut self,
        req: &MoveRequest,
        ids: FreshIds,
        now: Timestamp,
    ) -> Result<MoveOutcome, CallError> {
        let MoveRequest {
            group_id,
            channel_id,
            target,
            to_channel,
            to,
            by,
        } = req;
        let (id, index) = self.moderated(group_id, channel_id, target)?;
        let call_limit = match *to {
            // "Another" call channel (§9.6): the participant's own channel
            // is no move at all.
            _ if to_channel == channel_id => return Err(CallError::BadRequest),
            MoveTarget::NotCallChannel => return Err(CallError::BadRequest),
            MoveTarget::Denied => return Err(CallError::Forbidden),
            MoveTarget::Allowed { call_limit } => call_limit,
        };
        let to_scope = channel_scope(group_id, to_channel);
        if let Some(dest) = self.live_for(&to_scope)
            && dest.count_without(target) >= dest.caps.max_participants
        {
            return Err(CallError::CallFull);
        }
        let old = self
            .calls
            .get(&id)
            .map(|c| c.participants[index].clone())
            .ok_or(CallError::NotFound)?;
        if old.suspended.is_some() {
            return Err(CallError::Conflict);
        }

        let mut effects = Vec::new();
        let departure = Departure {
            reason: ParticipantLeftReason::Moved,
            by: Some(by.clone()),
            moved_to: Some(to_channel.clone()),
        };
        self.end_participation(&id, index, departure, now, &mut effects);

        let mut dest = match self.live_for(&to_scope) {
            Some(dest) => dest.clone(),
            None => {
                let (topology, caps) = self.policy.channel_topology();
                let mut call = LiveCall::new(&ids.call, to_scope, topology, caps, target, now);
                call.active_since = Some(now);
                call
            }
        };
        dest.call_limit = dest.call_limit.newest(call_limit);
        let starts = dest.participants.is_empty();
        let others = dest.video_tracks_without(None);
        let camera = old.wire.camera && others < dest.caps.max_video_tracks;
        let screen = old.wire.screen && others + u32::from(camera) < dest.caps.max_video_tracks;
        let moved = Participation {
            wire: CallParticipant {
                session: ids.session.clone(),
                user: target.clone(),
                role: CallRole::Participant,
                joined_at: now,
                muted: old.wire.muted,
                deafened: old.wire.deafened,
                camera,
                screen,
                server_muted: false,
                server_deafened: false,
            },
            conn: old.conn,
            suspended: None,
        };
        let participant = moved.wire.clone();
        dest.participants.push(moved);
        if starts {
            effects.push(Self::started(&dest));
        } else {
            effects.push(Effect::Emit {
                audience: dest.audience(None),
                event: dest.participant_event(
                    ParticipantChange::Joined,
                    participant.clone(),
                    None,
                    None,
                    None,
                ),
            });
        }
        let snapshot = dest.snapshot();
        self.insert_call(dest);
        effects.push(Effect::Covered {
            conn: old.conn,
            channel_id: to_channel.clone(),
        });
        effects.push(Effect::Moved {
            conn: old.conn,
            call: Box::new(snapshot),
            session: ids.session,
        });
        Ok(MoveOutcome {
            participant,
            effects,
        })
    }

    /// `POST …/call/end` (§9.6): end the channel's call for everyone, each
    /// participation `ended` and the call `ended` with `endedBy`.
    pub fn end_call(
        &mut self,
        group_id: &LocalId,
        channel_id: &LocalId,
        by: &Actor,
        now: Timestamp,
    ) -> Result<Vec<Effect>, CallError> {
        let id = self
            .live_for(&channel_scope(group_id, channel_id))
            .map(|c| c.id.clone())
            .ok_or(CallError::NotFound)?;
        let mut effects = Vec::new();
        self.finish_call(
            &id,
            CallEndReason::Ended,
            Some(by.clone()),
            now,
            &mut effects,
        );
        Ok(effects)
    }

    /// A `call` channel was deleted (§5.5, §9.8): its call, if any, ends
    /// `ended` with no `endedBy`.
    pub fn channel_deleted(
        &mut self,
        group_id: &LocalId,
        channel_id: &LocalId,
        now: Timestamp,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        let id = self
            .live_for(&channel_scope(group_id, channel_id))
            .map(|c| c.id.clone());
        if let Some(id) = id {
            self.finish_call(&id, CallEndReason::Ended, None, now, &mut effects);
        }
        effects
    }
}

/// The scope of a channel call.
fn channel_scope(group_id: &LocalId, channel_id: &LocalId) -> CallScope {
    CallScope::Channel {
        group_id: group_id.clone(),
        channel_id: channel_id.clone(),
    }
}
