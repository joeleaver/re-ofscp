//! A forwarding unit core on a real loopback UDP socket, with str0m
//! client peers, driven step by step on the test's thread (0028,
//! *Testing*). The rig plays the hub: it holds the roster, hands the
//! core each client's signals, and delivers the host's signals back to
//! the clients (or reports them undelivered).

use std::collections::{HashMap, HashSet};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{SessionId, Signal, TrackSource};
use re_ofscp_server::calls::sfu::{MediaFlags, Member, SfuCore, SfuOutput};
use str0m::media::Direction;

use super::sfu_peer::{ClientPeer, opus_frame, vp8_frame, vp8_sized};

/// How often the rig steps.
const TICK: Duration = Duration::from_millis(2);

/// How often a streaming client sends a frame on each section.
const FRAME: Duration = Duration::from_millis(20);

/// The core, its socket, the roster and the clients.
pub struct Rig {
    core: SfuCore,
    socket: UdpSocket,
    call: LocalId,
    roster: HashMap<SessionId, Member>,
    version: u64,
    /// The clients, by session.
    pub clients: HashMap<SessionId, ClientPeer>,
    /// Every signal the host sent, in order, by addressee.
    pub sent: Vec<(SessionId, Signal)>,
    /// Signals delivered but not yet taken by their client.
    inbox: Vec<(SessionId, Signal)>,
    /// Sessions the rig refuses delivery to (as to a suspended one).
    pub unreachable: HashSet<SessionId>,
    /// Clients that leave the host's offers unanswered: they are held
    /// here instead.
    pub silent: HashSet<SessionId>,
    /// The host's offers held for silent clients, in order.
    pub held: Vec<(SessionId, Signal)>,
    /// Every signal a client sent the host, in order.
    pub client_sent: Vec<(SessionId, Signal)>,
    /// Sections each client streams on.
    streaming: HashMap<SessionId, Vec<TrackSource>>,
    /// Sessions whose camera is simulcast: its layers' `rid`s and frame
    /// sizes. Each layer sends a keyframe first and when the host asks
    /// for one, interframes otherwise.
    simulcast: HashMap<SessionId, Vec<(String, usize)>>,
    /// Simulcast senders that ignore the host's keyframe requests.
    pub hold_keyframes: HashSet<SessionId>,
    /// The simulcast layers that have sent their first frame.
    started: HashSet<(SessionId, String)>,
    /// Datagrams to these addresses are dropped, all but one in `n`.
    pub lossy: HashMap<std::net::SocketAddr, (u32, u32)>,
    last_frame: Instant,
}

/// The session id `name`.
pub fn sid(name: &str) -> SessionId {
    SessionId::new(name).unwrap()
}

/// Flags with the camera on.
pub fn camera_on() -> MediaFlags {
    MediaFlags {
        camera: true,
        ..MediaFlags::default()
    }
}

impl Rig {
    /// A rig whose host offers are rolled back after `answer_timeout`,
    /// and whose layers follow the media budget alone: the rig's
    /// step-by-step timing makes a bandwidth estimate wander, which only
    /// the tests about it should see.
    pub fn new(answer_timeout: Duration) -> Self {
        Self::build(|core| {
            core.with_answer_timeout(answer_timeout)
                .without_bandwidth_estimate()
        })
    }

    /// A rig whose core `configure` sets up.
    pub fn build(configure: impl FnOnce(SfuCore) -> SfuCore) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let public = socket.local_addr().unwrap();
        Self {
            core: configure(SfuCore::new(public)),
            socket,
            call: LocalId::new("call_1").unwrap(),
            roster: HashMap::new(),
            version: 0,
            clients: HashMap::new(),
            sent: Vec::new(),
            inbox: Vec::new(),
            unreachable: HashSet::new(),
            silent: HashSet::new(),
            held: Vec::new(),
            client_sent: Vec::new(),
            streaming: HashMap::new(),
            simulcast: HashMap::new(),
            hold_keyframes: HashSet::new(),
            started: HashSet::new(),
            lossy: HashMap::new(),
            last_frame: Instant::now(),
        }
    }

    /// The core.
    pub fn core(&self) -> &SfuCore {
        &self.core
    }

    /// Set `session`'s flags in the roster (as a `call.participant`
    /// `updated` would).
    pub fn set(&mut self, session: &SessionId, flags: MediaFlags) {
        let resumes = self.roster.get(session).map_or(0, |m| m.resumes);
        self.roster.insert(
            session.clone(),
            Member {
                call: self.call.clone(),
                flags,
                resumes,
            },
        );
        self.sync();
    }

    /// `session` resumes (§9.3): its `updated` with `resumed: true`.
    pub fn resume(&mut self, session: &SessionId) {
        self.roster.get_mut(session).unwrap().resumes += 1;
        self.sync();
    }

    /// Give silent `session`'s held offers to it, in order.
    pub fn release(&mut self, session: &SessionId) {
        let (mine, others) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|(s, _)| s == session);
        self.held = others;
        self.inbox.extend(mine);
    }

    /// Take silent `session`'s held offers.
    pub fn take_held(&mut self, session: &SessionId) -> Vec<Signal> {
        let (mine, others): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|(s, _)| s == session);
        self.held = others;
        mine.into_iter().map(|(_, sig)| sig).collect()
    }

    /// The host's signals to `session` so far.
    pub fn sent_to(&self, session: &SessionId) -> Vec<&Signal> {
        self.sent
            .iter()
            .filter(|(s, _)| s == session)
            .map(|(_, sig)| sig)
            .collect()
    }

    /// End `session`'s participation (its `left`).
    pub fn remove(&mut self, session: &SessionId) {
        self.roster.remove(session);
        self.sync();
    }

    /// `name` joins with `flags` and offers `sources`.
    pub fn join(&mut self, name: &str, flags: MediaFlags, sources: &[TrackSource]) -> SessionId {
        let session = sid(name);
        self.set(&session, flags);
        let mut client = ClientPeer::new();
        let offer = client.offer(sources);
        self.clients.insert(session.clone(), client);
        self.signal(&session, offer);
        self.streaming.insert(session.clone(), sources.to_vec());
        session
    }

    /// `name` joins with `flags` and offers `sources`, its camera sent as
    /// simulcast on `layers` (`rid`, frame size), lowest first.
    pub fn join_simulcast(
        &mut self,
        name: &str,
        flags: MediaFlags,
        sources: &[TrackSource],
        layers: &[(&str, usize)],
    ) -> SessionId {
        let session = sid(name);
        self.set(&session, flags);
        let mut client = ClientPeer::new();
        let rids: Vec<&str> = layers.iter().map(|(r, _)| *r).collect();
        let offer = client.offer_with(sources, Direction::SendOnly, &rids);
        self.clients.insert(session.clone(), client);
        self.signal(&session, offer);
        self.streaming.insert(session.clone(), sources.to_vec());
        self.simulcast.insert(
            session.clone(),
            layers.iter().map(|(r, n)| ((*r).to_owned(), *n)).collect(),
        );
        session
    }

    /// Hand `signal` from `session` to the core, as the hub takes it now.
    pub fn signal(&mut self, session: &SessionId, signal: Signal) {
        let resumes = self.roster.get(session).map_or(0, |m| m.resumes);
        self.signal_stamped(session, resumes, signal);
    }

    /// Hand `signal` from `session` to the core, as the hub took it when
    /// `session` had resumed `resumes` times.
    pub fn signal_stamped(&mut self, session: &SessionId, resumes: u64, signal: Signal) {
        self.client_sent.push((session.clone(), signal.clone()));
        let mut out = Vec::new();
        let call = self.call.clone();
        self.core
            .signal(&call, session, resumes, signal, Instant::now(), &mut out);
        self.route(out);
    }

    /// The host's offers to `session` so far.
    pub fn offers_to(&self, session: &SessionId) -> Vec<&Signal> {
        self.sent
            .iter()
            .filter(|(s, sig)| s == session && matches!(sig, Signal::Offer { .. }))
            .map(|(_, sig)| sig)
            .collect()
    }

    /// `session` reloads: a new client peer connection, whose initial
    /// offer sends `sources` (§9.3), replaces its old one, which goes
    /// quiet.
    pub fn reload(&mut self, session: &SessionId, sources: &[TrackSource]) {
        let mut client = ClientPeer::new();
        let offer = client.offer(sources);
        self.clients.insert(session.clone(), client);
        self.inbox.retain(|(s, _)| s != session);
        self.signal(session, offer);
        self.streaming.insert(session.clone(), sources.to_vec());
    }

    /// Stream `sources` from `session` (in place of what it streamed).
    pub fn stream(&mut self, session: &SessionId, sources: &[TrackSource]) {
        self.streaming.insert(session.clone(), sources.to_vec());
    }

    /// `session`'s simulcast camera stops sending layer `rid` (as an
    /// encoder drops its top layer on a weak uplink).
    pub fn drop_layer(&mut self, session: &SessionId, rid: &str) {
        if let Some(layers) = self.simulcast.get_mut(session) {
            layers.retain(|(r, _)| r != rid);
        }
    }

    /// Stop `session` streaming.
    pub fn mute_client(&mut self, session: &SessionId) {
        self.streaming.remove(session);
    }

    /// Run for `d`: clients stream, answer the host's offers (unless
    /// silent) and take its answers.
    pub fn run(&mut self, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            self.step();
            std::thread::sleep(TICK);
        }
    }

    /// Run until `done` holds, for at most `limit`.
    pub fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&Self) -> bool) {
        let end = Instant::now() + limit;
        while !done(self) {
            assert!(Instant::now() < end, "timed out");
            self.step();
            std::thread::sleep(TICK);
        }
    }

    /// Every client connected and holding `n` forwarded sections.
    pub fn settled(&self, n: usize) -> bool {
        self.clients
            .values()
            .all(|c| c.connected && c.forwarded.len() == n)
    }

    /// One step of everything.
    fn step(&mut self) {
        let mut buf = vec![0_u8; 2048];
        while let Ok((n, source)) = self.socket.recv_from(&mut buf) {
            self.core.receive(source, &buf[..n], Instant::now());
        }
        let mut out = Vec::new();
        self.core.poll(Instant::now(), &mut out);
        self.route(out);
        for (session, signal) in std::mem::take(&mut self.inbox) {
            if self.silent.contains(&session) && matches!(signal, Signal::Offer { .. }) {
                self.held.push((session, signal));
                continue;
            }
            let reply = self.clients.get_mut(&session).and_then(|c| c.take(&signal));
            if let Some(reply) = reply {
                self.signal(&session, reply);
            }
        }
        if self.last_frame.elapsed() >= FRAME {
            self.last_frame = Instant::now();
            for (session, sources) in &self.streaming {
                let Some(client) = self.clients.get_mut(session) else {
                    continue;
                };
                for source in sources {
                    if *source == TrackSource::Camera
                        && let Some(layers) = self.simulcast.get(session)
                    {
                        if !client.connected {
                            continue;
                        }
                        let mut frames = Vec::new();
                        for (i, (rid, size)) in layers.iter().enumerate() {
                            let asked = !self.hold_keyframes.contains(session)
                                && client.wants_keyframe.remove(&Some(rid.clone()));
                            let first = self.started.insert((session.clone(), rid.clone()));
                            let tag = u8::try_from(i + 1).unwrap();
                            frames
                                .push((Some(rid.as_str()), vp8_sized(tag, *size, asked || first)));
                        }
                        client.send_layers(*source, &frames);
                        continue;
                    }
                    let frame = match source {
                        TrackSource::Camera | TrackSource::Screen => vp8_frame(1),
                        _ => opus_frame(1),
                    };
                    client.send(*source, &frame);
                }
            }
        }
        for client in self.clients.values_mut() {
            client.pump();
        }
    }

    /// Send the core's datagrams and deliver its signals.
    fn route(&mut self, out: Vec<SfuOutput>) {
        for output in out {
            match output {
                SfuOutput::Transmit {
                    destination,
                    contents,
                } => {
                    if let Some((count, n)) = self.lossy.get_mut(&destination) {
                        *count += 1;
                        if *count % *n != 0 {
                            continue;
                        }
                    }
                    let _ = self.socket.send_to(&contents, destination);
                }
                SfuOutput::Signal {
                    session,
                    signal,
                    ticket,
                    ..
                } => {
                    if self.unreachable.contains(&session) {
                        self.core.undelivered(&session, ticket);
                        continue;
                    }
                    self.sent.push((session.clone(), signal.clone()));
                    self.inbox.push((session, signal));
                }
            }
        }
    }

    fn sync(&mut self) {
        self.version += 1;
        self.core.sync(self.version, self.roster.clone());
    }
}
