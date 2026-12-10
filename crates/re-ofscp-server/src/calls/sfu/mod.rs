//! The in-process forwarding unit (§9.4 `sfu`; docs/decisions/0028,
//! *SFU: str0m, in process*).
//!
//! * `roster`: the §9.5 state it enforces, and each session's resume
//!   count, written by the hub under the call lock in step with the
//!   machine.
//! * `route`: what is forwarded, and to whom (§9.4, §9.5).
//! * `layers`: which simulcast layer of each sender's video a receiver
//!   gets, within its media budget and measured bandwidth (§9.4).
//! * `egress`, `month` and `capacity`: the provider-wide egress budget
//!   each receiver gets a share of, and the monthly ceiling; what is
//!   measured against them, and whether a new receiver is admitted
//!   (0028, *Egress*).
//! * `sdp`: what is read from a client's descriptions before they are
//!   applied: which peer connection sent one, how many sections an offer
//!   sends, and whether an answer fits the host's offer.
//! * `peer`: one participant's str0m connection (ICE-lite, one host
//!   candidate) and its negotiation (§9.3, §9.4): the client offers
//!   first, then the host offers whenever its forwarded set changes (host
//!   impolite); the host follows a rejoiner, and replaces a connection a
//!   client's answer cannot continue with an initial offer of its own.
//! * `demux` and `sched`: which connection a datagram is for, and which
//!   connections are due, so a datagram or a tick costs one connection.
//! * `core`: the sans-IO unit: signals, datagrams and time in; datagrams
//!   and the host's signals out.
//! * `io`: the media loop, its socket and tasks, and the hub's handle.
//!
//! The core is public so `tests/calls_sfu_media.rs` can drive it with
//! real str0m client peers over loopback UDP (0028, *Testing*).

mod capacity;
mod core;
mod demux;
mod egress;
mod io;
mod layers;
mod month;
mod peer;
mod roster;
mod route;
mod sched;
mod sdp;

pub use self::capacity::{Capacity, DATAGRAM_OVERHEAD_BYTES, Load, RESERVATION_TTL, Refusal};
pub use self::core::{CHOOSE_INTERVAL, INITIAL_ESTIMATE_BPS, SfuCore, SfuOutput, Ticket};
pub use self::egress::{MEDIA_SHARE_PERCENT, MIN_RECEIVER_FLOOR_BPS, media_budget_bps};
pub use self::io::{Sfu, SfuListen, SfuRefused};
pub use self::layers::{MEDIA_BUDGET_BPS, STEP_UP_HOLD};
pub use self::month::Month;
pub use self::peer::ANSWER_TIMEOUT;
pub use self::roster::{MediaFlags, Member, Roster};
pub use self::sdp::MAX_SENDING_SECTIONS;
