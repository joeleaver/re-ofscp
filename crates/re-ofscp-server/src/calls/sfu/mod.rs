//! The in-process forwarding unit (§9.4 `sfu`; docs/decisions/0028,
//! *SFU: str0m, in process*).
//!
//! * `roster`: the §9.5 state it enforces, written by the hub under the
//!   call lock in step with the machine.
//! * `route`: what is forwarded, and to whom (§9.4, §9.5).
//! * `sdp`: what is read from a client's offer before it is applied: which
//!   peer connection sent it, and how many sections it sends.
//! * `peer`: one participant's str0m connection (ICE-lite, one host
//!   candidate) and its negotiation: the client offers first, then the
//!   host offers whenever its forwarded set changes (host impolite).
//! * `demux` and `sched`: which connection a datagram is for, and which
//!   connections are due, so a datagram or a tick costs one connection.
//! * `core`: the sans-IO unit: signals, datagrams and time in; datagrams
//!   and the host's signals out.
//! * `io`: the media loop, its socket and tasks, and the hub's handle.
//!
//! The core is public so `tests/calls_sfu_media.rs` can drive it with
//! real str0m client peers over loopback UDP (0028, *Testing*).

mod core;
mod demux;
mod io;
mod peer;
mod roster;
mod route;
mod sched;
mod sdp;

pub use self::core::{SfuCore, SfuOutput, Ticket};
pub use self::io::{Sfu, SfuListen, SfuRefused};
pub use self::peer::ANSWER_TIMEOUT;
pub use self::roster::{MediaFlags, Member, Roster};
pub use self::sdp::MAX_SENDING_SECTIONS;
