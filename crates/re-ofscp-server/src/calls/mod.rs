//! Real-time calls (spec §9; decision 0028).
//!
//! `config` reads the `CALLS_*` settings and `ice` mints each session's
//! `iceServers`. The rest is the pure call state machine: [`Calls`] decides every
//! join, leave, update, disconnect, moderation step and ring, and returns
//! the [`Effect`]s each one causes. It does no I/O, starts no tasks and
//! reads no clock: every operation takes `now`, and the ids a step may need
//! ([`FreshIds`]) are minted by the caller beforehand, so the machine is
//! deterministic under test.
//!
//! The async shell that applies the effects to the WebSocket registry, runs
//! the timers and owns the media plane is a separate layer (0028,
//! *Structure*). Everything here assumes it runs under that shell's one
//! lock, so a check and the change it guards are never split.
//!
//! Who may ring whom is not the machine's to decide: `ringing` asks the DM
//! layer through [`ringing::RingGate`] before a ring reaches the machine,
//! and the machine only acts on the answer ([`RingCheck`]; 0028, *Direct
//! calls*).
//!
//! What a ring tells the callee outside their connections (the ring,
//! ring-ended and missed-call pushes and the `missedCall` feed entry) is
//! `notices`, which the shell hands each ring's start and end.

mod call_limit;
mod commands;
pub mod config;
mod direct;
mod error;
mod events;
mod fanout;
mod follow;
pub mod host;
mod hub;
pub mod ice;
mod join;
mod join_apply;
pub mod limits;
pub mod live;
mod moderation;
pub mod notices;
mod notices_push;
mod policy;
pub mod ringing;
pub mod routes;
mod session;
pub mod sfu;
mod sfu_capacity;
mod signal;
mod snapshots;
mod state;

pub use self::call_limit::CallLimitAt;
pub use self::commands::{CALL_COMMANDS, Sender};
pub use self::error::{CallError, Unavailable};
pub use self::events::{Audience, Effect, RingOutcome};
pub use self::fanout::FanOutHold;
pub use self::hub::CallHub;
pub use self::join::{Admission, ChannelAccess, JoinFlags, JoinRequest, Joined};
pub use self::join::{JoinKind, JoinPlan, RingCheck};
pub use self::moderation::{MoveOutcome, MoveRequest, MoveTarget, ServerFlags};
pub use self::policy::{DEFAULT_GRACE, FreshIds, MAX_GRACE, Policy, PolicyError};
pub use self::session::Updated;
pub use self::signal::SignalRoute;
pub use self::state::Calls;

#[cfg(test)]
#[path = "direct_tests.rs"]
mod direct_tests;
#[cfg(test)]
#[path = "join_tests.rs"]
mod join_tests;
#[cfg(test)]
#[path = "live_tests.rs"]
mod live_tests;
#[cfg(test)]
#[path = "moderation_tests.rs"]
mod moderation_tests;
#[cfg(test)]
#[path = "session_tests.rs"]
mod session_tests;
#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod snapshot_tests;
#[cfg(test)]
#[path = "test_support.rs"]
mod test_support;
