//! The media loop: the forwarding unit's one UDP socket and its own tokio
//! task (0028, *In process, not beside it*), so a burst of media never
//! stalls HTTP.
//!
//! [`Sfu`] is the hub's handle. Signals reach the loop through a bounded
//! queue that is only ever offered to (the hub holds the call lock), and
//! participant state through the [`Roster`]. The loop delivers the host's
//! own signals back through the hub, which checks under the call lock
//! that the addressee is still a participant and not suspended.

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{CallParticipant, SessionId, Signal};
use ofscp_core::ws::{Event, ParticipantChange};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use super::core::{SfuCore, SfuOutput};
use super::roster::{MediaFlags, Roster};
use crate::calls::hub::CallHub;

/// Signals waiting for the media loop. A participant's signals are rate
/// limited (§9.9; 0028, *Limits and abuse*), so this fills only if the
/// loop stalls.
const SIGNAL_QUEUE: usize = 1024;

/// The longest datagram read (anything longer is not WebRTC media).
const DATAGRAM_MAX: usize = 2048;

/// How long the loop sleeps when no connection has asked to be woken.
const IDLE: Duration = Duration::from_secs(1);

/// Where the forwarding unit listens, and what it tells clients.
#[derive(Debug)]
pub struct SfuListen {
    /// The media socket, already bound (on loopback, at the guest port
    /// jkbase forwards to; 0028 *Infrastructure*).
    pub socket: UdpSocket,
    /// The host candidate: the public address that reaches `socket`.
    pub public: SocketAddr,
}

/// A signal for the media loop.
#[derive(Debug)]
struct Inbound {
    call: LocalId,
    session: SessionId,
    signal: Signal,
}

/// The media loop is too far behind to take a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the forwarding unit is busy")]
pub struct SfuBusy;

/// The hub's handle on the forwarding unit. Dropping it ends the loop.
#[derive(Debug)]
pub struct Sfu {
    roster: Arc<Roster>,
    signals: mpsc::Sender<Inbound>,
    public: SocketAddr,
}

impl Sfu {
    /// Start the media loop on `runtime`, delivering the host's signals
    /// through `hub`.
    pub fn start(listen: SfuListen, hub: Weak<CallHub>, runtime: &Handle) -> Self {
        let roster = Arc::new(Roster::default());
        let (signals, inbound) = mpsc::channel(SIGNAL_QUEUE);
        let public = listen.public;
        runtime.spawn(run(listen, roster.clone(), inbound, hub));
        Self {
            roster,
            signals,
            public,
        }
    }

    /// The host candidate clients are told.
    pub fn public_addr(&self) -> SocketAddr {
        self.public
    }

    /// Hand `signal`, from `from` in `call`, to the forwarding unit. Under
    /// the call lock: `from` enters the roster with its state as the
    /// machine holds it now, before the loop can see the signal.
    pub fn signal(
        &self,
        call: &LocalId,
        from: &CallParticipant,
        signal: Signal,
    ) -> Result<(), SfuBusy> {
        self.roster
            .admit(&from.session, call, MediaFlags::from(from));
        self.signals
            .try_send(Inbound {
                call: call.clone(),
                session: from.session.clone(),
                signal,
            })
            .map_err(|_| SfuBusy)
    }

    /// Follow a call event the machine emitted, under the call lock: a
    /// participant's new state is enforced from here on, and an ended
    /// participation releases its media (§9.5).
    pub fn observe(&self, event: &Event) {
        let Event::CallParticipant(p) = event else {
            return;
        };
        let session = &p.participant.session;
        if p.state == ParticipantChange::Left {
            self.roster.remove(session);
        } else {
            self.roster
                .update(session, MediaFlags::from(&p.participant));
        }
    }
}

/// The loop: until the hub drops its handle.
async fn run(
    listen: SfuListen,
    roster: Arc<Roster>,
    mut inbound: mpsc::Receiver<Inbound>,
    hub: Weak<CallHub>,
) {
    let SfuListen { socket, public } = listen;
    let mut core = SfuCore::new(public);
    let mut buf = vec![0_u8; DATAGRAM_MAX];
    let mut out = Vec::new();
    loop {
        sync(&mut core, &roster);
        let now = Instant::now();
        core.poll(now, &mut out);
        if !flush(&mut core, &socket, &hub, &mut out).await {
            return;
        }
        let deadline = core.deadline().unwrap_or(now + IDLE);
        tokio::select! {
            read = socket.recv_from(&mut buf) => match read {
                Ok((n, source)) => {
                    if let Some(datagram) = buf.get(..n) {
                        core.receive(source, datagram, Instant::now());
                    }
                }
                // A UDP read error is about one datagram (an ICMP
                // error for an earlier send, say), never the socket.
                Err(e) => tracing::debug!(error = %e, "reading the sfu socket failed"),
            },
            next = inbound.recv() => {
                let Some(Inbound { call, session, signal }) = next else {
                    return;
                };
                sync(&mut core, &roster);
                core.signal(&call, &session, signal, Instant::now(), &mut out);
            }
            () = roster.changed() => {}
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
        }
    }
}

/// Bring `core` up to the roster's latest version.
fn sync(core: &mut SfuCore, roster: &Roster) {
    if let Some((version, members)) = roster.changed_since(core.roster_version()) {
        core.sync(version, members);
    }
}

/// Send what the core produced. `false` once the hub is gone.
async fn flush(
    core: &mut SfuCore,
    socket: &UdpSocket,
    hub: &Weak<CallHub>,
    out: &mut Vec<SfuOutput>,
) -> bool {
    for output in out.drain(..) {
        match output {
            SfuOutput::Transmit {
                destination,
                contents,
            } => {
                if let Err(e) = socket.send_to(&contents, destination).await {
                    tracing::debug!(error = %e, "writing the sfu socket failed");
                }
            }
            SfuOutput::Signal {
                call,
                session,
                signal,
            } => {
                let Some(hub) = hub.upgrade() else {
                    return false;
                };
                if !hub.deliver_sfu_signal(&call, &session, signal) {
                    core.undelivered(&session);
                }
            }
        }
    }
    true
}
