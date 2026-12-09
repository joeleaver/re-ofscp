//! A forwarding unit core with str0m client peers, driven step by step on
//! the test's thread, on a simulated clock and a simulated network (0028,
//! *Testing*). The rig plays the hub: it holds the roster, hands the
//! core each client's signals, and delivers the host's signals back to
//! the clients (or reports them undelivered).
//!
//! Time is the rig's own: each step runs the core and the clients at the
//! rig's time, then moves it to the next thing due (a connection's timer,
//! a frame, the core's next choice). Datagrams are delivered at once, at
//! the time they were sent, over a network with no queue: a zero-delay
//! link of unbounded capacity, unless a test makes one lossy or narrows
//! it ([`Rig::narrow`]). So what a test sees, bandwidth estimates
//! included, does not depend on how fast or how loaded the machine
//! running it is.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ofscp_core::LocalId;
use ofscp_core::wire::{SessionId, Signal, TrackSource};
use re_ofscp_server::calls::sfu::{Load, MediaFlags, Member, SfuCore, SfuOutput};
use str0m::media::Direction;

use super::sfu_peer::{ClientPeer, opus_frame, vp8_frame, vp8_sized};

/// The longest the rig's time moves in one step.
const MAX_STEP: Duration = Duration::from_millis(5);

/// The shortest it moves, so time always runs on.
const MIN_STEP: Duration = Duration::from_micros(100);

/// The address clients reach the core at.
const CORE_ADDR: &str = "192.0.2.1:3478";

/// The most rounds of datagrams one step delivers: an exchange that never
/// settles is a bug.
const MAX_ROUNDS: usize = 1_000;

/// How often a streaming client sends a frame on each section.
const FRAME: Duration = Duration::from_millis(20);

/// What a datagram costs a narrowed link beyond its contents, in bytes:
/// its IPv4 and UDP headers.
const DATAGRAM_HEADERS: usize = 28;

/// Where in a frame the rig stamps when it was sent ([`Rig::sent_at`]):
/// past [`super::sfu_peer::tag_of`]'s byte, as a big-endian count of
/// frame times since the rig started.
const STAMP: std::ops::Range<usize> = 11..19;

/// A narrowed link from the core to one client: a bottleneck of `bps`
/// bits per second with a drop-tail queue holding at most `queue` of
/// sending, as a home uplink or a NAT's shared bucket at the edge.
struct Narrow {
    bps: u64,
    queue: Duration,
    /// When the bottleneck is done sending what it holds.
    free_at: Instant,
}

impl Narrow {
    /// When a datagram of `len` bytes handed to the link `now` arrives:
    /// once everything queued before it and it itself are sent; `None`
    /// when the queue is full and it is dropped.
    fn admit(&mut self, now: Instant, len: usize) -> Option<Instant> {
        let start = self.free_at.max(now);
        if start.saturating_duration_since(now) > self.queue {
            return None;
        }
        let bits = u128::try_from(len + DATAGRAM_HEADERS).unwrap_or(u128::MAX) * 8;
        let micros = bits * 1_000_000 / u128::from(self.bps.max(1));
        let arrives = start + Duration::from_micros(u64::try_from(micros).unwrap_or(u64::MAX));
        self.free_at = arrives;
        Some(arrives)
    }
}

/// The core, the roster, the clients and the network between them.
pub struct Rig {
    core: SfuCore,
    public: SocketAddr,
    /// The rig's time.
    now: Instant,
    call: LocalId,
    roster: HashMap<SessionId, Member>,
    version: u64,
    /// The clients, by session (in order, so every run steps them the
    /// same way).
    pub clients: BTreeMap<SessionId, ClientPeer>,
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
    /// Sessions whose camera (not simulcast) sends frames of this many
    /// bytes, all keyframes, instead of [`vp8_frame`]'s.
    camera_sizes: HashMap<SessionId, usize>,
    /// Sessions whose screen sends keyframes of this many bytes instead
    /// of [`vp8_frame`]'s.
    screen_sizes: HashMap<SessionId, usize>,
    /// Simulcast senders that ignore the host's keyframe requests.
    pub hold_keyframes: HashSet<SessionId>,
    /// The simulcast layers that have sent their first frame.
    started: HashSet<(SessionId, String)>,
    /// Datagrams to these addresses are dropped, all but one in `n`.
    pub lossy: HashMap<SocketAddr, (u32, u32)>,
    /// Links from the core narrowed to a bottleneck, by client address.
    narrowed: HashMap<SocketAddr, Narrow>,
    /// Datagrams queued on narrowed links: when each arrives, source,
    /// destination, contents; in the order they were sent.
    queued: Vec<(Instant, SocketAddr, SocketAddr, Vec<u8>)>,
    last_frame: Instant,
    /// When the rig started: frame times are counted from it.
    epoch: Instant,
    /// Datagrams sent and not yet delivered: source, destination,
    /// contents.
    wire: Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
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
    /// A rig whose host offers are rolled back after `answer_timeout`.
    pub fn new(answer_timeout: Duration) -> Self {
        Self::build(|core| core.with_answer_timeout(answer_timeout))
    }

    /// A rig whose core `configure` sets up.
    pub fn build(configure: impl FnOnce(SfuCore) -> SfuCore) -> Self {
        let public: SocketAddr = CORE_ADDR.parse().unwrap();
        let core = configure(SfuCore::new(public));
        // After the core's own start, which reads the wall clock.
        let now = Instant::now();
        Self {
            core,
            public,
            now,
            call: LocalId::new("call_1").unwrap(),
            roster: HashMap::new(),
            version: 0,
            clients: BTreeMap::new(),
            sent: Vec::new(),
            inbox: Vec::new(),
            unreachable: HashSet::new(),
            silent: HashSet::new(),
            held: Vec::new(),
            client_sent: Vec::new(),
            streaming: HashMap::new(),
            simulcast: HashMap::new(),
            camera_sizes: HashMap::new(),
            screen_sizes: HashMap::new(),
            hold_keyframes: HashSet::new(),
            started: HashSet::new(),
            lossy: HashMap::new(),
            narrowed: HashMap::new(),
            queued: Vec::new(),
            last_frame: now,
            epoch: now,
            wire: Vec::new(),
        }
    }

    /// The rig's time.
    pub fn now(&self) -> Instant {
        self.now
    }

    /// The core.
    pub fn core(&self) -> &SfuCore {
        &self.core
    }

    /// The rig's call.
    pub fn call(&self) -> &LocalId {
        &self.call
    }

    /// The load the core measured since it was last taken, as the media
    /// loop takes it to publish.
    pub fn take_load(&mut self) -> Option<Load> {
        self.core.take_load()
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
        let mut client = ClientPeer::at(self.now);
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
        let mut client = ClientPeer::at(self.now);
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
            .signal(&call, session, resumes, signal, self.now, &mut out);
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
        let mut client = ClientPeer::at(self.now);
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

    /// `session`'s camera, not simulcast, sends frames of `bytes` bytes.
    pub fn camera_size(&mut self, session: &SessionId, bytes: usize) {
        self.camera_sizes.insert(session.clone(), bytes);
    }

    /// `session`'s screen sends keyframes of `bytes` bytes.
    pub fn screen_size(&mut self, session: &SessionId, bytes: usize) {
        self.screen_sizes.insert(session.clone(), bytes);
    }

    /// Narrow the link from the core to `session`'s client to `bps` bits
    /// per second, through a queue holding at most `queue` of sending
    /// (datagrams beyond it are dropped), from the rig's time on. Its
    /// bandwidth estimate then follows: the delay the queue adds and the
    /// datagrams it drops are what TWCC measures.
    pub fn narrow(&mut self, session: &SessionId, bps: u64, queue: Duration) {
        let addr = self.clients[session].addr();
        let free_at = self.narrowed.get(&addr).map_or(self.now, |n| n.free_at);
        self.narrowed.insert(
            addr,
            Narrow {
                bps,
                queue,
                free_at,
            },
        );
    }

    /// Restore the link to `session`'s client to unbounded capacity:
    /// what its queue holds still arrives when it would have, and what
    /// is sent from now on arrives at once.
    pub fn widen(&mut self, session: &SessionId) {
        let addr = self.clients[session].addr();
        self.narrowed.remove(&addr);
    }

    /// Stop `session` streaming.
    pub fn mute_client(&mut self, session: &SessionId) {
        self.streaming.remove(session);
    }

    /// Run for `d` of the rig's time: clients stream, answer the host's
    /// offers (unless silent) and take its answers.
    pub fn run(&mut self, d: Duration) {
        let end = self.now + d;
        while self.now < end {
            self.step();
        }
    }

    /// Run until `done` holds, for at most `limit` of the rig's time.
    pub fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&Self) -> bool) {
        let end = self.now + limit;
        while !done(self) {
            assert!(self.now < end, "timed out");
            self.step();
        }
    }

    /// Every client connected and holding `n` forwarded sections.
    pub fn settled(&self, n: usize) -> bool {
        self.clients
            .values()
            .all(|c| c.connected && c.forwarded.len() == n)
    }

    /// One step of everything at the rig's time, then on to the next
    /// thing due.
    fn step(&mut self) {
        let now = self.now;
        let mut out = Vec::new();
        self.core.poll(now, &mut out);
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
        if now >= self.last_frame + FRAME {
            self.last_frame += FRAME;
            self.send_frames();
        }
        self.exchange();
        self.now = self.next_due().max(now + MIN_STEP);
    }

    /// The next time something is due: a connection's timer, the core's
    /// next choice, a frame; within [`MAX_STEP`].
    fn next_due(&mut self) -> Instant {
        let mut next = (self.now + MAX_STEP).min(self.last_frame + FRAME);
        if let Some(t) = self.core.deadline() {
            next = next.min(t);
        }
        for client in self.clients.values() {
            if let Some(t) = client.deadline() {
                next = next.min(t);
            }
        }
        if let Some(t) = self.queued.iter().map(|(t, ..)| *t).min() {
            next = next.min(t);
        }
        next
    }

    /// When the frame `frame` was sent by its client, as the rig stamps
    /// every frame it sends: so what a receiver got can be told apart by
    /// when it left its sender, however late it arrived. `None` for a
    /// frame too short to carry the stamp.
    pub fn sent_at(&self, frame: &[u8]) -> Option<Instant> {
        let stamp = u64::from_be_bytes(frame.get(STAMP)?.try_into().ok()?);
        Some(self.epoch + FRAME * u32::try_from(stamp).ok()?)
    }

    /// Each streaming client sends a frame on each of its sections, each
    /// stamped with the time ([`Rig::sent_at`]).
    fn send_frames(&mut self) {
        let tick = self
            .last_frame
            .saturating_duration_since(self.epoch)
            .as_micros()
            / FRAME.as_micros();
        let stamp = u64::try_from(tick).unwrap().to_be_bytes();
        let stamped = |mut frame: Vec<u8>| {
            if let Some(at) = frame.get_mut(STAMP) {
                at.copy_from_slice(&stamp);
            }
            frame
        };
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
                        let frame = vp8_sized(tag, *size, asked || first);
                        frames.push((Some(rid.as_str()), stamped(frame)));
                    }
                    client.send_layers(*source, &frames);
                    continue;
                }
                let frame = match source {
                    TrackSource::Camera => self
                        .camera_sizes
                        .get(session)
                        .map_or_else(|| vp8_frame(1), |n| vp8_sized(1, *n, true)),
                    TrackSource::Screen => self
                        .screen_sizes
                        .get(session)
                        .map_or_else(|| vp8_frame(1), |n| vp8_sized(1, *n, true)),
                    _ => opus_frame(1),
                };
                client.send(*source, &stamped(frame));
            }
        }
    }

    /// Run the clients and the core at the rig's time, delivering what
    /// each sends the others, until nobody has anything more to send.
    fn exchange(&mut self) {
        let now = self.now;
        let (due, queued): (Vec<_>, Vec<_>) = std::mem::take(&mut self.queued)
            .into_iter()
            .partition(|(t, ..)| *t <= now);
        self.queued = queued;
        self.wire.extend(
            due.into_iter()
                .map(|(_, from, to, contents)| (from, to, contents)),
        );
        for round in 0.. {
            assert!(round < MAX_ROUNDS, "the datagrams never settle");
            for client in self.clients.values_mut() {
                let from = client.addr();
                for (to, contents) in client.poll_at(now) {
                    self.wire.push((from, to, contents));
                }
            }
            if self.wire.is_empty() {
                return;
            }
            for (from, to, contents) in std::mem::take(&mut self.wire) {
                if to == self.public {
                    self.core.receive(from, &contents, now);
                } else if let Some(client) = self.clients.values_mut().find(|c| c.addr() == to) {
                    client.receive_at(now, from, &contents);
                }
            }
            let mut out = Vec::new();
            self.core.poll(now, &mut out);
            self.route(out);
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
                    if let Some(link) = self.narrowed.get_mut(&destination) {
                        if let Some(at) = link.admit(self.now, contents.len()) {
                            self.queued.push((at, self.public, destination, contents));
                        }
                        continue;
                    }
                    self.wire.push((self.public, destination, contents));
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
