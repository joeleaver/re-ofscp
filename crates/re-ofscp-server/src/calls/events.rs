//! The machine's output: the events a step emits and to whom, and the
//! timers and side work it asks the shell for (§9.8; 0028, *Audience*,
//! *Timers*).

use std::time::Duration;

use ofscp_core::wire::SessionId;
use ofscp_core::ws::Event;
use ofscp_core::{Actor, DmId, LocalId};

use crate::ws::ConnId;

/// Who an emitted event goes to (§9.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// A channel call's event: every connection subscribed to the channel,
    /// plus `participants` (each participant's bound connection, whether
    /// or not it is subscribed). The shell de-duplicates per connection.
    Channel {
        /// The group.
        group_id: LocalId,
        /// The `call` channel.
        channel_id: LocalId,
        /// The bound connections of the call's participants that should
        /// hear it, the subject of a `left` event included.
        participants: Vec<ConnId>,
    },
    /// Every authenticated connection of these actors on this host, with
    /// no subscription needed (a direct call's events, `call.ring`).
    Actors(Vec<Actor>),
}

/// How a ring ended (§9.7), for the shell's notification and push work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingOutcome {
    /// The callee joined.
    Answered,
    /// The callee declined.
    Declined,
    /// The caller left, or its participation ended, while it rang.
    Cancelled,
    /// No one answered within `ringSeconds`.
    Missed,
}

impl RingOutcome {
    /// Whether §9.7 asks for a `missedCall` notification and a missed-call
    /// push to the callee.
    pub fn is_missed_call(self) -> bool {
        matches!(self, Self::Missed | Self::Cancelled)
    }
}

/// One thing a step caused, in the order the shell must apply them.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    /// Send `event` to `audience`.
    Emit {
        /// Who hears it.
        audience: Audience,
        /// What (`call.started`, `call.participant`, `call.ended`,
        /// `call.ring`), boxed because events are large and effects are
        /// moved around in vectors.
        event: Box<Event>,
    },
    /// Start the suspend grace: after `after`, call
    /// [`super::Calls::grace_expired`] with these values (§9.3).
    ScheduleGrace {
        /// The call.
        call: LocalId,
        /// The suspended session.
        session: SessionId,
        /// The suspension this timer belongs to.
        generation: u64,
        /// How long to wait.
        after: Duration,
    },
    /// Start the ring timeout: after `after`, call
    /// [`super::Calls::ring_expired`] with these values (§9.7).
    ScheduleRing {
        /// The ringing call.
        call: LocalId,
        /// The ring this timer belongs to.
        generation: u64,
        /// `ringSeconds`.
        after: Duration,
    },
    /// Connection `conn` is sent a snapshot of the channel call in
    /// `channel_id` that includes every step so far: its `call.joined`
    /// acknowledgement or `call.moved`. Channel events queued for the
    /// fan-out until now are covered for it, so the worker never hands it
    /// one late, after it left the call (`fanout.rs`, `snapshots.rs`).
    /// Comes after the step's own events.
    Covered {
        /// The connection.
        conn: ConnId,
        /// The call's channel.
        channel_id: LocalId,
    },
    /// Send `call.moved` to `conn`: the call session it was moved into
    /// (§9.6). The shell adds the session's `iceServers`.
    Moved {
        /// The moved participant's connection.
        conn: ConnId,
        /// The call it is now in.
        call: Box<ofscp_core::wire::Call>,
        /// Its new session.
        session: SessionId,
    },
    /// A direct call started ringing (§9.7). The shell sends the ring
    /// push to the callee's devices with no live connection.
    RingStarted {
        /// The call.
        call: LocalId,
        /// Its conversation.
        dm_id: DmId,
        /// Who rang.
        caller: Actor,
        /// Who is rung.
        callee: Actor,
        /// Whether it is a video call.
        video: bool,
        /// How long it rings.
        rings_for: Duration,
    },
    /// A direct call stopped ringing (§9.7). The shell sends the ring-ended
    /// push, and for a missed or cancelled ring the callee's `missedCall`
    /// notification and missed-call push.
    RingEnded {
        /// The call.
        call: LocalId,
        /// Its conversation.
        dm_id: DmId,
        /// Who rang.
        caller: Actor,
        /// Who was rung.
        callee: Actor,
        /// How it ended.
        outcome: RingOutcome,
    },
}
