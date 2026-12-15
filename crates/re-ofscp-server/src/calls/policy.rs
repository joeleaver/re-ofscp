//! What the machine is configured with: the topologies the provider hosts,
//! direct calls and their ring time, and the suspend grace (§9.1, §9.3).

use std::num::NonZeroU32;
use std::time::Duration;

use ofscp_core::LocalId;
use ofscp_core::wire::{CallTopology, SessionId, TopologyCaps};

/// The longest a suspended participation may wait for a resume (§9.3: at
/// most 30 seconds).
pub const MAX_GRACE: Duration = Duration::from_secs(30);

/// The suspend grace decision 0028 chose (*Timers*), the spec's
/// recommendation (§9.3).
pub const DEFAULT_GRACE: Duration = Duration::from_secs(15);

/// The fewest participants a topology may be capped at: a call is between
/// at least two people (`provider-discovery.json` requires a topology's
/// `maxParticipants >= 2`, §9.1). A call's own `limits` may go lower, to a
/// channel's `callLimit` of 1 (§9.2), which this does not bound.
const MIN_PARTICIPANTS: u32 = 2;

/// The machine's configuration, checked once when it is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    topologies: Topologies,
    ring: Option<Duration>,
    grace: Duration,
}

/// Why a [`Policy`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Neither topology is offered (§9.1: at least one is present).
    #[error("a call host offers mesh, sfu or both")]
    NoTopology,
    /// A topology caps calls below two participants.
    #[error("a topology admits at least two participants")]
    TooFewParticipants,
    /// The grace exceeds the spec's 30 seconds, or is zero.
    #[error("the suspend grace is between 1 ms and 30 s")]
    Grace,
    /// A ring time with no direct calls, of zero, or past `ringSeconds`.
    #[error("the ring time is above zero and within ringSeconds, with direct calls hosted")]
    Ring,
}

impl Policy {
    /// A policy offering the given topologies with their caps (§9.1).
    /// `ring_seconds` is `Some` when the provider hosts direct calls
    /// (`directCalls` and `ringSeconds`, §9.1); `grace` is how long a
    /// suspended participation waits for a resume (§9.3).
    pub fn new(
        mesh: Option<TopologyCaps>,
        sfu: Option<TopologyCaps>,
        ring_seconds: Option<NonZeroU32>,
        grace: Duration,
    ) -> Result<Self, PolicyError> {
        if [mesh, sfu]
            .iter()
            .flatten()
            .any(|caps| caps.max_participants < MIN_PARTICIPANTS)
        {
            return Err(PolicyError::TooFewParticipants);
        }
        if grace.is_zero() || grace > MAX_GRACE {
            return Err(PolicyError::Grace);
        }
        let topologies = match (mesh, sfu) {
            (Some(mesh), Some(sfu)) => Topologies::Both { mesh, sfu },
            (Some(mesh), None) => Topologies::Mesh(mesh),
            (None, Some(sfu)) => Topologies::Sfu(sfu),
            (None, None) => return Err(PolicyError::NoTopology),
        };
        Ok(Self {
            topologies,
            ring: ring_seconds.map(|s| Duration::from_secs(u64::from(s.get()))),
            grace,
        })
    }

    /// This policy with direct calls ringing for `after` instead of the
    /// `ringSeconds` it advertises: a test seam
    /// (`AppStateBuilder::call_ring`), so a ring can be missed without
    /// waiting out the advertised time. Refused unless direct calls are
    /// hosted and `after` is above zero and within `ringSeconds`, so a
    /// ring never outlasts what clients were told (§9.1).
    pub fn ring_after(mut self, after: Duration) -> Result<Self, PolicyError> {
        match self.ring {
            Some(advertised) if !after.is_zero() && after <= advertised => {
                self.ring = Some(after);
                Ok(self)
            }
            _ => Err(PolicyError::Ring),
        }
    }

    /// Whether direct calls are hosted (§9.1 `directCalls`).
    pub fn direct_calls(&self) -> bool {
        self.ring.is_some()
    }

    /// How long a direct call rings, when direct calls are hosted.
    pub fn ring(&self) -> Option<Duration> {
        self.ring
    }

    /// The suspend grace.
    pub fn grace(&self) -> Duration {
        self.grace
    }

    /// The topology and caps a new channel call gets: `sfu` when offered,
    /// else `mesh` (0028, *Choosing one per call*).
    pub(super) fn channel_topology(&self) -> (CallTopology, TopologyCaps) {
        match self.topologies {
            Topologies::Sfu(sfu) | Topologies::Both { sfu, .. } => (CallTopology::Sfu, sfu),
            Topologies::Mesh(mesh) => (CallTopology::Mesh, mesh),
        }
    }

    /// The topology and caps a new direct call gets: `mesh` when offered,
    /// else `sfu`.
    pub(super) fn direct_topology(&self) -> (CallTopology, TopologyCaps) {
        match self.topologies {
            Topologies::Mesh(mesh) | Topologies::Both { mesh, .. } => (CallTopology::Mesh, mesh),
            Topologies::Sfu(sfu) => (CallTopology::Sfu, sfu),
        }
    }
}

/// The topologies offered: at least one, by construction (§9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Topologies {
    Mesh(TopologyCaps),
    Sfu(TopologyCaps),
    Both {
        mesh: TopologyCaps,
        sfu: TopologyCaps,
    },
}

/// The ids a step may need, minted by the caller before it takes the lock
/// (minting can fail, the machine cannot). A step uses `call` only when it
/// starts a call and `session` only when it creates a participation; ids it
/// does not use are dropped. Both must be fresh: never the id of a live
/// call, nor a session already issued in this process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshIds {
    /// The id for a call this step starts.
    pub call: LocalId,
    /// The session for a participation this step creates.
    pub session: SessionId,
}
