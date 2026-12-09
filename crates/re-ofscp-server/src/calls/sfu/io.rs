//! The media loop: the forwarding unit's one UDP socket and its own tokio
//! task (0028, *In process, not beside it*), so a burst of media never
//! stalls HTTP.
//!
//! [`Sfu`] is the hub's handle. Signals reach the loop through a bounded
//! queue that is only ever offered to (the hub holds the call lock), and
//! participant state through the [`Roster`]. The loop never takes the
//! call lock itself: it queues the host's own signals for a delivery
//! task, which hands each to the hub in order; the hub checks under the
//! call lock that the addressee is still a participant and not
//! suspended, and the task reports the ones it dropped back to the loop.

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{CallParticipant, SessionId, Signal};
use ofscp_core::ws::{Event, ParticipantChange};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use super::capacity::Capacity;
use super::core::{SfuCore, SfuOutput, Ticket};
use super::roster::{MediaFlags, Roster};
use super::sdp::{self, OfferRefused};
use crate::calls::hub::CallHub;

/// Signals waiting for the media loop, and the host's signals waiting for
/// delivery. A participant's signals are rate limited (§9.9; 0028,
/// *Limits and abuse*), so these fill only if a task stalls.
const SIGNAL_QUEUE: usize = 1024;

/// The longest datagram read (anything longer is not WebRTC media).
const DATAGRAM_MAX: usize = 2048;

/// The most datagrams read in one go before the connections are run.
const READ_BATCH: usize = 64;

/// How long the loop sleeps when no connection has asked to be woken.
const IDLE: Duration = Duration::from_secs(1);

/// Where the forwarding unit listens, what it tells clients, and what it
/// may send.
#[derive(Debug)]
pub struct SfuListen {
    /// The media socket, already bound (on loopback, at the guest port
    /// jkbase forwards to; 0028 *Infrastructure*).
    pub socket: UdpSocket,
    /// The host candidate: the public address that reaches `socket`.
    pub public: SocketAddr,
    /// The egress budget and monthly ceiling, and what is measured
    /// against them (0028, *Egress*).
    pub capacity: Arc<Capacity>,
}

/// A signal for the media loop.
#[derive(Debug)]
struct Inbound {
    call: LocalId,
    session: SessionId,
    /// The sender's resume count when the hub took the signal.
    resumes: u64,
    signal: Signal,
}

/// A host signal for the hub to deliver.
#[derive(Debug)]
struct Delivery {
    call: LocalId,
    session: SessionId,
    signal: Signal,
    ticket: Ticket,
}

/// Why the forwarding unit did not take a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SfuRefused {
    /// The media loop is too far behind to take it.
    #[error("the forwarding unit is busy")]
    Busy,
    /// The offer is not one the unit accepts.
    #[error(transparent)]
    Offer(#[from] OfferRefused),
}

/// The hub's handle on the forwarding unit. Dropping it ends the loop.
#[derive(Debug)]
pub struct Sfu {
    roster: Arc<Roster>,
    signals: mpsc::Sender<Inbound>,
    public: SocketAddr,
    capacity: Arc<Capacity>,
}

impl Sfu {
    /// Start the media loop on `runtime`, delivering the host's signals
    /// through `hub`.
    pub fn start(listen: SfuListen, hub: Weak<CallHub>, runtime: &Handle) -> Self {
        let roster = Arc::new(Roster::default());
        let (signals, inbound) = mpsc::channel(SIGNAL_QUEUE);
        let public = listen.public;
        let capacity = listen.capacity.clone();
        runtime.spawn(run(listen, roster.clone(), inbound, hub));
        Self {
            roster,
            signals,
            public,
            capacity,
        }
    }

    /// The host candidate clients are told.
    pub fn public_addr(&self) -> SocketAddr {
        self.public
    }

    /// The egress budget and monthly ceiling, and what is measured
    /// against them.
    pub fn capacity(&self) -> &Arc<Capacity> {
        &self.capacity
    }

    /// Hand `signal`, from `from` in `call`, to the forwarding unit. Under
    /// the call lock: `from` enters the roster with its state as the
    /// machine holds it now, before the loop can see the signal. An offer
    /// that sends on too many sections (or does not parse) is refused
    /// here, so its sender is told.
    pub fn signal(
        &self,
        call: &LocalId,
        from: &CallParticipant,
        signal: Signal,
    ) -> Result<(), SfuRefused> {
        if let Signal::Offer { sdp, .. } = &signal {
            sdp::check_offer(sdp)?;
        }
        self.hand_off(call, &from.session, MediaFlags::from(from), signal)
    }

    /// Admit `session` and queue `signal` for the loop. A session the
    /// queue refuses is released again if this signal admitted it, so the
    /// roster holds no session the loop never heard from.
    fn hand_off(
        &self,
        call: &LocalId,
        session: &SessionId,
        flags: MediaFlags,
        signal: Signal,
    ) -> Result<(), SfuRefused> {
        let (admitted, resumes) = self.roster.admit(session, call, flags);
        let queued = self.signals.try_send(Inbound {
            call: call.clone(),
            session: session.clone(),
            resumes,
            signal,
        });
        if queued.is_err() {
            if admitted {
                self.roster.remove(session);
            }
            return Err(SfuRefused::Busy);
        }
        Ok(())
    }

    /// Follow a call event the machine emitted, under the call lock: a
    /// participant's new state is enforced from here on, an ended
    /// participation releases its media (§9.5), and a resume makes the
    /// host follow the rejoiner (§9.3). The machine emits the resume's
    /// `updated` before it relays any signal from the rejoiner, so the
    /// loop, which syncs the roster before it takes each signal, follows
    /// the resume before it sees the rejoiner's first offer.
    pub fn observe(&self, event: &Event) {
        let Event::CallParticipant(p) = event else {
            return;
        };
        let session = &p.participant.session;
        if p.state == ParticipantChange::Left {
            self.roster.remove(session);
            self.capacity.release(session);
        } else {
            self.roster
                .update(session, MediaFlags::from(&p.participant));
            if p.resumed {
                self.roster.resumed(session);
            }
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
    let SfuListen {
        socket,
        public,
        capacity,
    } = listen;
    let (deliveries, queue) = mpsc::channel(SIGNAL_QUEUE);
    let (lost, mut undelivered) = mpsc::channel(SIGNAL_QUEUE);
    tokio::spawn(deliver(queue, lost, hub));
    let mut core = SfuCore::new(public).with_egress_budget(capacity.media_budget());
    let mut buf = vec![0_u8; DATAGRAM_MAX];
    let mut out = Vec::new();
    loop {
        sync(&mut core, &roster);
        let now = Instant::now();
        core.poll(now, &mut out);
        if let Some(load) = core.take_load() {
            capacity.publish(load);
        }
        if !flush(&mut core, &socket, &capacity, &deliveries, &mut out).await {
            return;
        }
        let deadline = core.deadline().unwrap_or(now + IDLE);
        tokio::select! {
            read = socket.recv_from(&mut buf) => {
                take(&mut core, read, &buf);
                // Whatever else has arrived, before the connections run.
                for _ in 1..READ_BATCH {
                    match socket.try_recv_from(&mut buf) {
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        read => take(&mut core, read, &buf),
                    }
                }
            },
            next = inbound.recv() => {
                let Some(Inbound { call, session, resumes, signal }) = next else {
                    return;
                };
                sync(&mut core, &roster);
                core.signal(&call, &session, resumes, signal, Instant::now(), &mut out);
            }
            Some((session, ticket)) = undelivered.recv() => {
                core.undelivered(&session, ticket);
            }
            () = roster.changed() => {}
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {}
        }
    }
}

/// Feed one read of the socket to `core`.
fn take(core: &mut SfuCore, read: std::io::Result<(usize, SocketAddr)>, buf: &[u8]) {
    match read {
        Ok((n, source)) => {
            if let Some(datagram) = buf.get(..n) {
                core.receive(source, datagram, Instant::now());
            }
        }
        // A UDP read error is about one datagram (an ICMP error for an
        // earlier send, say), never the socket.
        Err(e) => tracing::debug!(error = %e, "reading the sfu socket failed"),
    }
}

/// Bring `core` up to the roster's latest version.
fn sync(core: &mut SfuCore, roster: &Roster) {
    if let Some((version, members)) = roster.changed_since(core.roster_version()) {
        core.sync(version, members);
    }
}

/// Send what the core produced, metering every datagram sent (0028,
/// *Monthly quota*). `false` once the delivery task is gone (the hub is).
async fn flush(
    core: &mut SfuCore,
    socket: &UdpSocket,
    capacity: &Capacity,
    deliveries: &mpsc::Sender<Delivery>,
    out: &mut Vec<SfuOutput>,
) -> bool {
    for output in out.drain(..) {
        match output {
            SfuOutput::Transmit {
                destination,
                contents,
            } => match socket.send_to(&contents, destination).await {
                Ok(n) => capacity.sent(n),
                Err(e) => tracing::debug!(error = %e, "writing the sfu socket failed"),
            },
            SfuOutput::Signal {
                call,
                session,
                signal,
                ticket,
            } => {
                let delivery = Delivery {
                    call,
                    session,
                    signal,
                    ticket,
                };
                match deliveries.try_send(delivery) {
                    Ok(()) => {}
                    // As if the hub had dropped it: the peer waits for
                    // its client's next signal.
                    Err(mpsc::error::TrySendError::Full(d)) => {
                        core.undelivered(&d.session, d.ticket)
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return false,
                }
            }
        }
    }
    true
}

/// The delivery task: hands the host's signals to the hub one at a time,
/// in the order the loop made them, and reports the ones it dropped.
/// Taking the call lock here, not in the loop, keeps media flowing while
/// a command holds it.
async fn deliver(
    mut queue: mpsc::Receiver<Delivery>,
    lost: mpsc::Sender<(SessionId, Ticket)>,
    hub: Weak<CallHub>,
) {
    while let Some(d) = queue.recv().await {
        let Some(hub) = hub.upgrade() else {
            return;
        };
        let delivered = hub.deliver_sfu_signal(&d.call, &d.session, d.signal);
        drop(hub);
        if !delivered && lost.send((d.session, d.ticket)).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ice() -> Signal {
        Signal::Ice {
            candidate: ofscp_core::wire::IceCandidate {
                candidate: String::new(),
                sdp_mid: None,
                sdp_m_line_index: None,
                username_fragment: None,
            },
        }
    }

    /// A handle on no loop, handing signals to `signals`.
    fn handle(signals: mpsc::Sender<Inbound>) -> Sfu {
        let config = crate::calls::config::CallsConfig::from_lookup(&|_: &str| None)
            .expect("the defaults")
            .sfu;
        Sfu {
            roster: Arc::new(Roster::default()),
            signals,
            public: SocketAddr::from(([127, 0, 0, 1], 9)),
            capacity: Arc::new(Capacity::new(
                &config,
                Arc::new(crate::signing::SystemClock),
            )),
        }
    }

    #[test]
    fn a_session_the_queue_refuses_is_released_from_the_roster() {
        let (signals, _inbound) = mpsc::channel(1);
        let sfu = handle(signals);
        let call = LocalId::new("call_1").unwrap();
        let (a, b) = (
            SessionId::new("cps_a").unwrap(),
            SessionId::new("cps_b").unwrap(),
        );
        let flags = MediaFlags::default();
        assert_eq!(sfu.hand_off(&call, &a, flags, ice()), Ok(()));
        // The queue is full: b is refused and not left in the roster.
        assert_eq!(sfu.hand_off(&call, &b, flags, ice()), Err(SfuRefused::Busy));
        assert!(!sfu.roster.contains(&b));
        // a, already a member, stays one when its next signal is refused.
        assert_eq!(sfu.hand_off(&call, &a, flags, ice()), Err(SfuRefused::Busy));
        assert!(sfu.roster.contains(&a));
    }

    /// A resume's `updated` counts in the roster, and a signal handed off
    /// after it carries the new count, so the loop tells it from one
    /// taken before (0028, *Negotiation*).
    #[test]
    fn a_resume_is_counted_and_stamps_the_signals_after_it() {
        use crate::calls::test_support::{actor, scope, t};
        use ofscp_core::wire::{CallRole, CallScopeIds};
        use ofscp_core::ws::CallParticipantEvent;

        let (signals, mut inbound) = mpsc::channel(4);
        let sfu = handle(signals);
        let call = LocalId::new("call_1").unwrap();
        let a = SessionId::new("cps_a").unwrap();
        let flags = MediaFlags::default();
        assert_eq!(sfu.hand_off(&call, &a, flags, ice()), Ok(()));
        assert_eq!(inbound.try_recv().unwrap().resumes, 0);
        let resumed = |resumed| {
            Event::CallParticipant(CallParticipantEvent {
                call_id: call.clone(),
                scope: CallScopeIds::from(&scope("chn_voice")),
                state: ParticipantChange::Updated,
                participant: CallParticipant {
                    session: a.clone(),
                    user: actor("jane@a.com"),
                    role: CallRole::Participant,
                    joined_at: t(0),
                    muted: false,
                    deafened: false,
                    camera: false,
                    screen: false,
                    server_muted: false,
                    server_deafened: false,
                },
                reason: None,
                moved_to: None,
                by: None,
                resumed,
            })
        };
        // A plain update is not a resume.
        sfu.observe(&resumed(false));
        assert_eq!(sfu.hand_off(&call, &a, flags, ice()), Ok(()));
        assert_eq!(inbound.try_recv().unwrap().resumes, 0);
        sfu.observe(&resumed(true));
        assert_eq!(sfu.hand_off(&call, &a, flags, ice()), Ok(()));
        assert_eq!(inbound.try_recv().unwrap().resumes, 1);
    }
}
