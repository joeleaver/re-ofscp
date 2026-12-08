//! A participation's own life after it joined: `call.leave`, `call.update`,
//! a dropped connection and its grace, and losing access (§9.3, §9.5).

use ofscp_core::wire::{CallParticipant, CallScope, SessionId, Timestamp};
use ofscp_core::ws::{CallUpdate, ParticipantChange, ParticipantLeftReason};
use ofscp_core::{Actor, LocalId};

use super::error::CallError;
use super::events::Effect;
use super::state::{Calls, Departure, Suspension};
use crate::ws::ConnId;

/// A participant's state after a change, for the acknowledgement or the
/// route's response, with the effects the change caused.
#[derive(Debug, Clone, PartialEq)]
pub struct Updated {
    /// The participant as it now stands.
    pub participant: CallParticipant,
    /// The events the change caused; none when nothing changed.
    pub effects: Vec<Effect>,
}

impl Calls {
    /// The index of `actor`'s participation in call `id`, if it is bound
    /// to `conn` and live there (§9.3: participation belongs to the
    /// connection that joined).
    pub(super) fn bound_index(&self, actor: &Actor, conn: ConnId, id: &LocalId) -> Option<usize> {
        let call = self.calls.get(id)?;
        let index = call.index_of_actor(actor)?;
        call.participants[index].bound_to(conn).then_some(index)
    }

    /// `call.leave` (§9.3): end the sender's participation with `left`. A
    /// call the connection is not in answers `not_found`. The shell
    /// answers `call.left` after applying the effects.
    pub fn leave(
        &mut self,
        actor: &Actor,
        conn: ConnId,
        call: &LocalId,
        now: Timestamp,
    ) -> Result<Vec<Effect>, CallError> {
        let index = self
            .bound_index(actor, conn, call)
            .ok_or(CallError::NotFound)?;
        let mut effects = Vec::new();
        let departure = Departure::plain(ParticipantLeftReason::Left);
        self.end_participation(call, index, departure, now, &mut effects);
        Ok(effects)
    }

    /// `call.update` (§9.5): change the sender's own `muted`, `deafened`,
    /// `camera` and `screen`. Refused with `bad_request` when it would
    /// leave the participant deafened but not muted, and with
    /// `video_limit` when it would take the call's camera and screen flags
    /// past `maxVideoTracks`; a refusal changes nothing. Emits
    /// `call.participant` `updated` only when something changed.
    pub fn update(
        &mut self,
        actor: &Actor,
        conn: ConnId,
        update: &CallUpdate,
    ) -> Result<Updated, CallError> {
        let index = self
            .bound_index(actor, conn, &update.call)
            .ok_or(CallError::NotFound)?;
        let Some(call) = self.calls.get_mut(&update.call) else {
            return Err(CallError::NotFound);
        };
        let now_state = &call.participants[index].wire;
        let muted = update.muted.unwrap_or(now_state.muted);
        let deafened = update.deafened.unwrap_or(now_state.deafened);
        let camera = update.camera.unwrap_or(now_state.camera);
        let screen = update.screen.unwrap_or(now_state.screen);
        if deafened && !muted {
            return Err(CallError::BadRequest);
        }
        let before = call.participants[index].video_tracks();
        let after = u32::from(camera) + u32::from(screen);
        let others = call.video_tracks_without(Some(index));
        if after > before && others + after > call.caps.max_video_tracks {
            return Err(CallError::VideoLimit);
        }
        let p = &mut call.participants[index].wire;
        let changed =
            (p.muted, p.deafened, p.camera, p.screen) != (muted, deafened, camera, screen);
        p.muted = muted;
        p.deafened = deafened;
        p.camera = camera;
        p.screen = screen;
        let participant = p.clone();
        let effects = if changed {
            vec![Effect::Emit {
                audience: call.audience(None),
                event: call.participant_event(
                    ParticipantChange::Updated,
                    participant.clone(),
                    None,
                    None,
                    None,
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

    /// The connection `conn` closed or its heartbeat timed out (§9.3,
    /// *Disconnects*): suspend every participation bound to it. A
    /// suspended participant stays in `participants`, gets no signalling,
    /// and ends `disconnected` when its grace expires unless resumed. No
    /// event is emitted for the suspension itself.
    pub fn disconnect(&mut self, conn: ConnId) -> Vec<Effect> {
        let mut bound: Vec<(LocalId, usize)> = self
            .calls
            .values()
            .flat_map(|c| {
                c.participants
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| p.bound_to(conn))
                    .map(|(i, _)| (c.id.clone(), i))
            })
            .collect();
        bound.sort();
        let after = self.policy.grace();
        let mut effects = Vec::new();
        for (id, index) in bound {
            let generation = self.next_generation();
            let Some(call) = self.calls.get_mut(&id) else {
                continue;
            };
            let p = &mut call.participants[index];
            p.suspended = Some(Suspension { generation });
            effects.push(Effect::ScheduleGrace {
                call: id,
                session: p.wire.session.clone(),
                generation,
                after,
            });
        }
        effects
    }

    /// A grace timer fired (§9.3): end the participation `disconnected` if
    /// it is still the same suspension. A resumed, replaced or ended
    /// participation, or a later suspension, makes the timer stale and
    /// this does nothing.
    pub fn grace_expired(
        &mut self,
        call: &LocalId,
        session: &SessionId,
        generation: u64,
        now: Timestamp,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        let index = self.calls.get(call).and_then(|c| {
            let i = c.index_of(session)?;
            let s = c.participants[i].suspended?;
            (s.generation == generation).then_some(i)
        });
        if let Some(index) = index {
            let departure = Departure::plain(ParticipantLeftReason::Disconnected);
            self.end_participation(call, index, departure, now, &mut effects);
        }
        effects
    }

    /// `actor` can no longer read the call's channel, or lost `call:join`
    /// there (§9.3, *Losing access*): end its participation in `scope`'s
    /// call with `access`, if that is still the participation `session`
    /// the re-check read before it looked. Nothing happens otherwise: not
    /// in that call, or in it with a newer session (it left and joined
    /// again while the check ran), whose join read access afresh.
    pub fn access_lost(
        &mut self,
        actor: &Actor,
        scope: &CallScope,
        session: &SessionId,
        now: Timestamp,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        let found = self.live_for(scope).and_then(|c| {
            let index = c.index_of_actor(actor)?;
            (c.participants[index].wire.session == *session).then(|| (c.id.clone(), index))
        });
        if let Some((id, index)) = found {
            let departure = Departure::plain(ParticipantLeftReason::Access);
            self.end_participation(&id, index, departure, now, &mut effects);
        }
        effects
    }
}
