//! The in-process forwarding unit (§9.4 `sfu`; docs/decisions/0028,
//! *SFU: str0m, in process*).
//!
//! * `roster`: the §9.5 state it enforces, written by the hub under the
//!   call lock in step with the machine.
//! * `route`: what is forwarded, and to whom (§9.4, §9.5).
//! * `peer`: one participant's str0m connection (ICE-lite, one host
//!   candidate) and its negotiation: the client offers first, then the
//!   host offers whenever its forwarded set changes (host impolite).
//! * `core`: the sans-IO unit: signals, datagrams and time in; datagrams
//!   and the host's signals out.
//! * `io`: the media loop, its socket and task, and the hub's handle.
//!
//! The core is public so `tests/calls_sfu_media.rs` can drive it with
//! real str0m client peers over loopback UDP (0028, *Testing*).

mod core;
mod io;
mod peer;
mod roster;
mod route;

pub use self::core::{SfuCore, SfuOutput};
pub use self::io::{Sfu, SfuBusy, SfuListen};
pub use self::peer::ANSWER_TIMEOUT;
pub use self::roster::{MediaFlags, Member, Roster};
