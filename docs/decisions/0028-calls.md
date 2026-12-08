# 0028: Real-time calls (§9), mesh and SFU

**Status:** accepted, being built in stages (see *Delivery*). Spec: `ofscp` main 682e3a1 (§9 came in ofscp#62, `callLimit` in ofscp#63).

## Decision in one paragraph

re-ofscp hosts calls in both topologies. A call is **live state held in memory** by the `re-ofscp` process: no schema, no rows. A pure state machine (`calls::state`) decides every join, leave, update and moderation step and returns the events it causes. A thin async shell applies the machine's output to the WebSocket registry, runs its timers, and owns the media plane. The **SFU runs in the same process**: a [str0m](https://github.com/algesten/str0m) forwarding unit driven over one UDP socket. **TURN is not ours**: `iceServers` comes from a pluggable ICE provider, Cloudflare Realtime TURN by default or any coturn-compatible server with a shared secret, and no TURN server runs in our binary. Nothing is hosted unless the operator sets `CALLS_ENABLED=true` (see *Capability gate*); then each topology is advertised in `capabilities.calls` only when its infrastructure is configured. Otherwise the provider advertises no calls and gives the §9.1 refusals. Production stays in that state until direct calls are built.

## Why in memory, and why one process

- A participation is bound to a WebSocket connection (§9.3). Connections live in this process's registry, and a restart drops them all. Nothing about a call can outlive the process that holds its connections, so persisting calls would only store stale state to clean up after a restart.
- re-ofscp runs as **one instance** (one jkbase VM; the WS registry, replay store and rate limits are already process-local). There is no second instance to share call state with.
- After a restart the calls are gone. Clients re-read snapshots after reconnecting (§9.2, *Call events have no cursor*), see `{ "state": "inactive" }`, and join as new. A `resume` naming a session the new process never saw is ignored, as §9.3 says for any ended session.
- If re-ofscp ever runs as several instances, calls need a home instance per call. The seam for that is the `calls::Calls` handle; everything behind it assumes one owner.

## Structure

```
calls/
  config.rs     CallsConfig from the environment; what discovery advertises
  state.rs      the pure machine: Calls, Call, Participation, the §9.3 join order,
  join*.rs,     one-call-per-actor, suspend/resume, video caps, moderation  (no I/O, no clock)
  session.rs, moderation.rs, direct.rs, signal.rs, policy.rs
  events.rs     the machine's output: Emit { audience, event } values
  live.rs       CallBook: the one Mutex<Calls>, shared with the groups layer (summary, callLimit)
  call_limit.rs callLimit by channel revision; the changes kept for joins and moves in flight
  hub.rs        async shell: applies output to the ws Registry, timers, ICE credentials
  fanout.rs     the ordered worker delivering channel-call events to non-participant subscribers
  follow.rs     re-checks participants on access changes; channel deletion
  host.rs       turns calls on when switched on with an ICE provider
  limits.rs     the per-actor bucket and the call.signal limits
  commands.rs   the call.* WebSocket commands -> machine
  routes.rs     REST: snapshot reads, moderation
  ice/          the IceProvider seam: Cloudflare Realtime TURN, coturn shared secret
  sfu/          the str0m forwarding unit: core.rs (sans-IO, every peer), peer.rs (one
                Rtc and its negotiation), route.rs (the §9.5 rules), roster.rs (the
                flags, written under the book lock), io.rs (the UDP socket and task)
```

**Ordering.** §9.3 requires `call.participant joined` to reach the other participants before any `call.signal` from the new session. Both go through each connection's single outbound queue (`ConnShared::deliver`). The join's events are queued while the state lock is held, before the `call.joined` ack is sent to the joiner. A connection's commands are handled one at a time, in order, so any signal from the new session is handled after its join has finished queueing those events. That holds whether the signal goes to a peer or to `sfu`, and whether or not the client waited for the ack (a channel call's id is already public in the channel's summary). So at every peer, every signal the joiner sends is queued after the event.

**Audience** (§9.8). Channel-call events go to the channel's subscribers (registry topic `channel:{id}`) plus every participant's connection, de-duplicated per connection. Direct-call events go to every authenticated connection of either participant (`send_to_actor`). `call.signal` goes to the one bound connection of `to`.

As built, a channel event reaches each participant's connection directly, under the lock, and the other subscribers through one ordered fan-out worker (`fanout.rs`). The worker reads the channel's readers afresh (`Hub::channel_readers`), so an event never reaches a subscriber whose access a just-committed change revoked. It then skips every connection that is a participant at that moment, whose `call.joined` acknowledgement carried a snapshot at least as new. It also skips a connection that was sent a snapshot of the channel's call after the event (in `call.joined` or `call.moved`) and has left the call since. The snapshot already holds the event, and the events after it reached that connection as a participant and are skipped for it, so a late copy would rewind its view: "mia left" after "mia rejoined". Each queued channel event gets a step number and each snapshot records the step it covers, by connection and channel, both under the call lock (`snapshots.rs`). The machine says which connection got a snapshot (`Effect::Covered`, after the step's own events, from every join of a channel call and every move), so its tests pin where snapshots are recorded. Events keep their order, because there is one worker and it takes jobs in the order the lock produced them.

Call events carry no cursor and are never replayed, and §9.8 gives a connected client no way to learn it missed one: it re-reads the snapshot only after it connects or gets a `truncated` subscribe (§9.2). Delivering late therefore needs two guarantees, and the fan-out keeps both:

- **No event older than the subscription.** Each job carries a `SubMark` from the registry (`Registry::mark`, the next subscription generation), taken under the call lock with the step that caused the event. The worker delivers only to subscriptions made (held) before that mark (`Registry::publish_marked`). Otherwise a client that reconnected and re-read the snapshot could receive an event queued before it subscribed. If the event that followed was then lost, the stale one would stand: "mia joined" with no "mia left". A subscription held before the mark but acknowledged after it gets the event after its ack, with its other held events. A subscription made before an event gets every later event too, in order, or its connection is closed. So an event that is older than the client's snapshot is always followed by the events after it.
- **No silent miss.** An event that cannot be delivered closes, with `1013`, every connection it would have reached: the channel's subscriptions made before its mark whose `include` takes it, less the participants (`Registry::close_subscribers`). They reconnect and re-read the channel's `call` summary or the snapshot, as a connection that falls behind is closed (`ws/registry.rs`). This happens in two cases:
  - *The queue is full.* It is bounded at 4,096 events (`FANOUT_QUEUE`), because the worker awaits a database read for each, and a slow database must not grow it without limit. Queueing happens under the lock, so it never waits; a refused event closes its subscribers there (`FanOutQueue::offer`, under the lock, book then registry).
  - *The access read fails, or never settles.* `Hub::channel_readers` answers `None` when the group kept changing through every attempt, and the worker treats that like a failure, not as "nobody can read". Nobody can be safely told the event (fail closed), and closing a connection discloses nothing about the channel's content. The one thing it can show is that something happened: a subscriber whose access was revoked but not yet re-checked can learn that from the close. While the database is down, every call event closes the channel's subscribers again, and they reconnect into the same outage. That is the cost of failing closed. Each close needs a call event, which needs a step a participant takes (joins and updates are rate-limited per actor), so the closes come no faster than the call changes.

  The one event dropped without a close is one queued while the hub itself is being dropped (the worker is gone): the process is shutting down, and every connection goes with it.

**Timers.** These are the suspend grace (15 s, inside the spec's 30 s cap) and the ring timeout (`ringSeconds`). Each is a tokio task holding `(call id, session, generation)`. When it fires, it asks the machine to end the participation only if that generation still holds, so a resumed or replaced participation is never ended by a stale timer. The machine takes `now` as an argument, like everything else (decision 0011's rule, though this code is in the server).

**Resume ordering** (§9.3, *Reconnecting*; lost-conn/ofscp#74). A resume emits `call.participant` `updated` with `resumed: true`, and the others must have it before any `call.signal` from the rejoiner. That holds by construction: the resume's events go into the participants' outbound queues while the hub holds the book lock (`Hub::apply`), and a signal is relayed only once the participation is bound to the sender's connection, which the same lock guards (`Calls::route_signal`). Each connection's queue is in order, so the event is ahead of any signal. `tests/calls_sessions.rs` sends the resume and a signal back to back and checks the order.

**Access.** A join checks the channel exactly as a subscribe does (`groups::access::can_read_channel`), then the `call:join` channel action. That action falls back to the group's entry, and when both omit it, to read access (§9.6). When the registry reports an `AccessChange`, the hub re-checks each participant of the affected group's calls, and a participant who can no longer read the channel, or no longer holds `call:join`, ends with `reason: "access"` (§9.3). That covers the same events that end subscriptions (§7.1, *Losing access*; security requirement 5). Deleting a `call` channel ends its call with `ended` (§5.5).

**`callLimit` ordering** (§9.6). A join or move reads the channel, awaits (the ICE mint), and only then takes the call lock, so a `PATCH` that changes `callLimit` can land in between. Every limit carries the channel revision it was read at or written in (`calls::CallLimitAt`), and the live call keeps the newest one it has seen: a join that read an older revision neither writes its limit back nor is admitted by it, and a `PATCH` whose report arrives late cannot undo a newer one. A call that does not exist yet can't hold a revision, so a join or move registers with the `CallBook` before it reads the channel (`CallBook::read_limit`), and while anyone is registered for a channel, the `PATCH`'s report is kept for them (`call_limit.rs`). Under the lock, the join uses the newer of what it read and what was reported. The registration ends when its `LimitRead` drops, so the book keeps only as many entries as there are joins and moves in flight. A `PATCH` reports only after its write commits, so a reader that registered after the report reads the new revision from the database.

**Capability gate.** `CallsConfig::capabilities()` decides what discovery advertises, and `calls::host` builds the call machine only when it is `Some`, so behaviour and discovery always agree. It is `None` unless `CALLS_ENABLED` is `true` (default `false`; anything but `true` or `false` is a configuration error) **and** an ICE provider is configured. The switch exists because §9.1 says a provider that hosts calls hosts direct calls too, and those aren't built yet (*Delivery*, stage 5). Production already has the Cloudflare TURN secrets set, so the secrets alone must not turn calls on. The operator turns calls on in production only once direct calls land. Without `calls`:
- `POST …/channels` with `type: "call"` answers `400`.
- The five call commands are standard commands answered with `bad_request` (they join `STANDARD_COMMANDS`).
- The call REST routes are not mounted, so they answer `404`.

**Command decoding.** `ofscp-core` checks each call command's shape while decoding (§9.3 step 1), so a malformed one is `bad_request` before any lookup:
- A present optional member must hold a value; a `null` is refused, never read as absent.
- `sdp` and a track's `mid` must not be empty.
- `to` beside a channel target is allowed, as `ws/call-join.json` leaves it unconstrained, and ignored (§9.7 gives it a meaning only for a direct call).
- The received `call.signal` event shares the command's signal members, so it is strict too: decision 0016 reads received events leniently, but a signal with a `null` part or an empty `sdp` can't be relayed or applied, so refusing it loses nothing.
- An ICE candidate's optional members (`sdpMid`, `sdpMLineIndex`, `usernameFragment`) still accept `null`, as the schema does (W3C `RTCIceCandidateInit` allows it).
- Ids (`call`, `groupId`, `channelId`) are typed `LocalId`, the crate's strict identifier rule (decision 0011). An id that cannot be one (`a.b`) is `bad_request` rather than `not_found`. Either way the client learns nothing about what exists.

`call` channels created before this gate existed stay readable and editable, and carry `call: { "state": "inactive" }` as `channel.json` requires. They have no call because nothing can join one.

## Topologies

**Choosing one per call** (§9.4: the host chooses at start, fixed for the call's life):
- A **channel call** gets `sfu` when it's advertised. It scales past 8, it enforces mute and video flags on the server (§9.5), and it keeps participants' addresses private, which §9.4 asks for in channels outsiders can join. It falls back to `mesh`.
- A **direct call** gets `mesh` when it's advertised. With two parties, media goes peer to peer with the lowest latency and costs no server bandwidth. It falls back to `sfu`.

**Caps.**
- `mesh` is advertised at the spec's ceiling, 8 participants and 4 video tracks.
- `sfu` caps are configuration (`CALLS_SFU_MAX_PARTICIPANTS`, default 25; `CALLS_SFU_MAX_VIDEO_TRACKS`, default 16), sized to the VM. They're enforced by the machine, so they're honest.

### SFU: str0m, in process

**str0m over webrtc-rs.**
- *Sans-IO.* str0m owns no sockets or tasks. We feed it datagrams and time, and it returns datagrams and events. That's what lets one UDP socket serve every participant (all that jkbase's L4 plane gives us), demultiplexed with `Rtc::accepts`. It also makes the SFU testable with controlled time.
- *Built for forwarding.* It supports ICE-lite, receiving simulcast (`rid`), TWCC bandwidth estimation per peer, PLI/FIR keyframe requests, and the direct (non-SDP-negotiated) media API an SFU uses to add and remove forwarded tracks.
- *Size and quality.* It's one maintained crate (0.26), MIT/Apache-2.0, with no async runtime of its own. webrtc-rs is a large async port of Pion. It brings its own tasks and interior locking into our runtime, and its sans-IO rewrite is not yet released. We need an SFU, not a browser-like peer, so str0m is the better fit.
- *Crypto backend:* `rust-crypto` (pure Rust DTLS/SRTP), with str0m's default features off. We'll revisit if profiling shows SRTP cost matters at our caps. **Correction (stage 4a):** this does not keep the build free of a C toolchain. str0m's DTLS crate, dimpl 0.9, depends on `aws-lc-rs` both directly and through its `rcgen` feature, which str0m-rust-crypto turns on unconditionally, so `aws-lc-sys` is built (it needs `cmake` and a C compiler). No str0m 0.26 feature set avoids it. The jkbase Rust buildpack must therefore carry a C toolchain; check this on the first deploy along with `rust-toolchain.toml`.

**In process, not beside it.**
- jkbase launches one binary per app, and the guest VM binds loopback only. An L4 port is forwarded to `127.0.0.1:guest_port`.
- A separate SFU process would need its own control channel to the call machine (who may send, who is muted, track labels) and its own lifecycle under jkbase.
- In process, the router reads participant state straight from the machine. Enforcing `muted`, `serverMuted`, `serverDeafened` and the `camera`/`screen` flags is then a lookup, not an RPC.
- The media loop runs on its own tokio task and socket, so a burst of media doesn't stall HTTP. If one process ever can't carry the media load, the `sfu` module's boundary (commands in, signals and stats out) is where it would split.

**How it forwards.**
- Each participant has one `Rtc` in ICE-lite mode with a host candidate at the public address, from configuration (`CALLS_SFU_PUBLIC_IP`, `CALLS_SFU_PUBLIC_PORT`): nothing inside the VM can learn it. The client offers to `"sfu"`, and the host answers.
- When the set of forwarded tracks for a client changes, the host sends its own `offer`. The host is impolite and the client polite (§9.4).
- Each forwarded media section is labelled with its source `session` in the host's `tracks`.
- The router drops microphone audio from a participant who is muted, and all audio, screen audio included, from one who is server-muted or server-deafened. It sends no audio to a server-deafened participant. It drops a camera or screen track whose flag is false, and screen audio while `screen` is false (§9.5).
- *Codecs:* each `Rtc` offers Opus, VP8 and H.264 only, so every sender's payload can be forwarded to every receiver unchanged.
- *The roster.* The media loop never reads the call machine. The hub keeps a `Roster` of each `sfu` session's call and flags (`muted`, `camera`, `screen`, `serverMuted`, `serverDeafened`), written under the book lock: a session is admitted when it first signals `"sfu"`, updated on every `call.participant` `joined` or `updated`, and removed on `left`. Each write bumps a version, and the loop syncs from it before it handles the next signal or datagram. So the flags the router enforces are exactly the machine's, and a session that left loses its `Rtc` and every forwarded section of its media on the next sync.
- *`screenAudio`* is shown only while `screen` is true. `muted` does not silence it: §9.5 has a muted participant send no *microphone* audio, so a muted presenter's shared video keeps its sound (Q122, lost-conn/ofscp#75; this replaces our first, stricter reading). `serverMuted` and `serverDeafened` silence it with every other audio track, and a server-deafened receiver gets none.
- *Unlabelled and simulcast sections.* A client section with no `tracks` label, or a label whose kind or direction does not match its SDP, is not forwarded. Packets carrying a `rid` are dropped until simulcast lands (stage 4b).
- *One connection per peer connection.* A client's offer whose SDP `sess-id` (the `o=` line, which JSEP keeps for the life of a peer connection and makes new for each one, RFC 8829 §5.2.1–5.2.2) differs from the one its host connection was made with is an initial offer from a new peer connection: the host drops the old `Rtc` and makes a new one (§9.3: such a connection "MUST" be replaced), even with a host offer in flight on the old one. An ICE restart keeps the `sess-id` and the connection. The others are re-offered in one offer that stops the old connection's sections and opens the new one's: forwarded sections are keyed by the sender's connection, not only its session, so a new connection's section is never taken for an old one at the same `mid`.
- *One section per source.* A sender's media is forwarded one section per `source`: the first section its `tracks` label `microphone`, `camera`, `screen` or `screenAudio`. Other sections it labels the same are not forwarded, so a sender cannot multiply its egress or slip past `maxVideoTracks`, which counts tracks (§9.1, §9.5). An offer that sends on more than 8 audio or video sections (`sendonly` or `sendrecv`, not rejected) is refused with `bad_request` before it reaches the loop (§9.4: `bad_request` for a malformed message); 8 leaves room for transceivers a client keeps after switching devices. Sections a client only receives on are not counted; the 128 KiB signal cap bounds them.
- *Keyframes.* A receiver's PLI/FIR is passed on to the sender of that section at most once a second per receiver and section, and a sender is asked at most once a second per track on its own account (a gap in its stream); a keyframe is also asked for when a section is first opened. So a receiver cannot make a sender produce keyframe after keyframe.
- *Per-packet cost.* Datagrams are routed without asking every connection: a STUN check by the host's ICE username fragment in its `USERNAME`, anything else by the source address a check last proved for a connection (at most 8 remembered per connection), with `Rtc::accepts` still having the final word. One that matches neither is dropped after two lookups. A poll runs only the connections that got input, were forwarded to, changed negotiation state, or whose timer is due (a timer queue); renegotiation looks at every connection only when the forwarded sets may have changed. The loop reads up to 64 datagrams before it polls.
- *Negotiation.* Perfect negotiation with the host impolite: a client offer that collides with a pending host offer is ignored, and the client (polite) rolls its own back and answers. The host's first answer is followed by an end-of-candidates `ice` signal; its one host candidate is in the SDP, and it learns the client's address from ICE itself (ICE-lite), so client candidates are accepted but not needed. A host offer not answered within 10 seconds is rolled back, as is one that could not be delivered (the session is suspended or gone). The peer then waits: the host offers again only after the client's next signal, so a silent client costs nothing.
- *Delivery of host signals.* The loop never takes the book lock. It queues each host signal (bounded, 1024) for a delivery task, which hands them to the hub one at a time in the order the loop made them. The hub delivers each under the book lock only if the session is still present, bound and not suspended, as `call.signal` with `from: "sfu"` and no `fromUser`, so it still follows every event already queued for that connection (*Ordering*). The task reports a signal it could not deliver back to the loop, naming the offer by its connection and number, so only that offer is rolled back if a later one is in flight by then. A signal the queue cannot take is treated as undelivered.
- *Back-pressure.* Client signals reach the loop over a bounded queue (1024). When it is full, `call.signal` is refused with `service_unavailable` and a retry hint, and a session that signal would have admitted to the roster is released again. No limit is keyed on a source IP; the per-actor signal bucket (§9.9) still applies first.
- **Simulcast** is advertised when enabled. The router forwards one layer per sender to each receiver, choosing the set that fits the smaller of the receiver's media budget (see *Egress*) and its measured bandwidth (str0m's TWCC estimate). It switches only at a keyframe, asking for one with PLI when it switches. A receiver can't yet pick a layer itself; the spec leaves that to future work (§13).

### ICE servers and TURN

**What `iceServers` holds.** Every session gets `iceServers` (§9.4): STUN, plus TURN with short-lived credentials minted for that session. No TURN server runs in our binary. A relay reaches the SFU at its public address like any other client.

**A pluggable provider.** `calls::ice::IceProvider` mints a session's list. Two implementations:
- **Cloudflare Realtime TURN** (the production default). The server calls `POST https://rtc.live.cloudflare.com/v1/turn/keys/{key id}/credentials/generate-ice-servers` with `Authorization: Bearer {token}` and `{"ttl": …}`, and hands the returned list to the client. It offers TURN over UDP and TCP on 3478 and TLS on 443, which covers networks that block UDP (§9.4's TCP/TLS SHOULD). Its STUN (`stun.cloudflare.com`) is free.
  - Secrets: `CALLS_TURN_CLOUDFLARE_KEY_ID`, `CALLS_TURN_CLOUDFLARE_API_TOKEN`.
  - The token never leaves the server, and neither it nor any minted credential is logged (`IceServer`'s `Debug` already redacts the credential).
  - The call goes through the outbound HTTP client with a fixed host, a timeout and a response-size cap. A failure answers the join with `service_unavailable` (503) rather than handing out a list without TURN.
- **coturn-compatible shared secret** (self-hosters and tests): the TURN REST scheme, username `<expiry>:<session>` and credential `base64(HMAC-SHA1(secret, username))`, with `CALLS_TURN_COTURN_SECRET` and `CALLS_TURN_COTURN_URLS`.

**Lifetime.** A TURN allocation re-authenticates on every refresh, so its credential has to outlive the call, and neither provider can tie it to the live participation. The ttl is configuration (`CALLS_TURN_TTL`, default 4 h), and credentials are minted per session, so one leaked list names one session for a bounded time. That's the §9.9 SHOULD met as far as either provider allows. Cloudflare credentials are revoked when the participation ends, and when a join that minted them is refused or cancelled; a revoke that fails is logged and the credential lives out its ttl. So does one whose mint was still in flight when its join was cancelled (the connection closed): Cloudflare may have created it, but the server never saw it, so it has nothing to revoke. coturn credentials cannot be revoked and simply expire.

**ICE-TCP straight to the SFU** is a follow-up for when jkbase has a TCP L4 listener. TURN over TLS already covers those clients.

## Infrastructure (jkbase)

- **UDP:** `[l4.sfu] proto = "udp"`, `guest_port = 24000`, `idle_timeout = 60` in `jkbase.toml`, with the external port pinned to 24000 by the jkbase admin after the first deploy that carries it. The public address is 54.39.17.150, IPv4 only. TURN is Cloudflare's, so there is no TURN port and no relay range.
- **Clients are SNATed.** A userspace relay delivers every client's datagrams from **10.254.254.1**, one distinct, stable source port per flow. ICE-lite still works: str0m keys peers by ICE credentials, and the host maps the alias back. But the SFU never sees a real client address, so **every limit keys on the authenticated actor or session, never on the source IP.** Peer-reflexive and XOR-MAPPED addresses show the alias.
- **Wake:** inbound UDP wakes a hibernated VM, and live flows keep it warm. A new flow is evicted after 5 s of silence until it has exchanged 1 KiB or 3 packets, which ICE does at once.
- **Config:** nothing is advertised without `CALLS_ENABLED=true`. Then the SFU is advertised only when `CALLS_SFU_PUBLIC_IP` and `CALLS_SFU_PUBLIC_PORT` are set, and `mesh` only when an ICE provider is. Production advertises a topology only once it works, so every merge conforms.

### Egress

The platform caps UDP egress per receiver IP (1 MiB/s, about 8 Mbps, counted on the real client IP before the SNAT), per destination /24 (8 MiB/s), per project (24 MiB/s, granted for the SFU) and platform-wide (64 MiB/s). There is no per-source ingress byte cap.
- **Per receiver:** the router keeps each receiver's media under 6 Mbps, leaving room for RTCP, RTX and padding. The worst case advertised (25 participants, 16 video) is 24 audio streams (≈1 Mbps), 15 cameras at the lowest layer (≈2.25 Mbps) and one screen (≈2.5 Mbps): ≈5.7 Mbps.
- **Measured bandwidth decides, not only the budget.** Clients behind one public NAT (an office, carrier-grade NAT) share one 1 MiB/s bucket at the edge, and the SFU can't see that, since every client is the same alias. So layer choice follows each receiver's TWCC estimate and degrades cleanly when it is far below the budget: lower layers first, then video paused before audio.
- **Provider-wide:** a configured budget (`CALLS_SFU_EGRESS_BPS`, default 24 MiB/s). When even audio plus the lowest layers won't fit another receiver, the join is refused with `service_unavailable` (503, "temporarily unavailable" in the §2.6 registry). It isn't `call_full`, which the registry reserves for the participant limit. Under pressure, layers degrade first.
- **Monthly quota:** UDP counts toward the project's bandwidth quota (100 GiB a month; Joe keeps it there for now), and exceeding it hibernates the whole provider. The SFU meters its egress per calendar month (UTC) against `CALLS_SFU_MONTHLY_BYTES`, **default 60 GiB** (it must be positive), which leaves the rest of the quota for messaging and media. Once the ceiling is reached, new sfu joins are refused with `service_unavailable` and a `detail` saying the provider's monthly call capacity is used up, so a call can never hibernate the provider. Calls already running are allowed to finish. Mesh calls are unaffected, since their media never crosses our VM.
- **Where these refusals sit:** §9.3 fixes the join order as `bad_request`, `not_found`, `forbidden`, `call_full`, `too_many_requests`, and has no capacity step. The 503s come last, after every check the spec orders, and change nothing, like any refusal.

## Limits and abuse (§9.9)

- **`call.signal`:** a per-participant token bucket of burst 100 and 50/s. That allows 50 in any one second and well over 20/s sustained. A signal is capped at 128 KiB (the floor is 64 KiB). Signals bypass the connection's general command bucket, which is sized for chat traffic, not ICE trickle bursts.
- **Joins, updates, declines and moves:** a per-actor bucket of burst 10 and 1/s. A move (§9.6) is charged to the moderator who makes it. A join or move takes its token *before* asking the ICE provider for credentials, so a rate-limited actor costs the provider nothing; a join still reports `too_many_requests` in its §9.3 place.
- **Rings:** per caller (burst 5, 1 per 10 s) and per caller–callee pair (one ringing at a time).
- Every bucket is keyed on the authenticated actor or the participant session. Source addresses are meaningless behind the SNAT (*Infrastructure*).
- As built, the signal bucket belongs to the connection. A connection holds at most one participation, so it is per participant, and it survives a `switched` swap on the same connection. When calls are hosted, the transport reads messages up to 256 KiB, so an oversized signal can be answered with `payload_too_large` rather than closed. Any other command over the configured message limit is still closed with `1009`. The per-actor bucket is taken after the command decodes and before the machine runs. For a join that can be admitted, it is taken before the ICE provider is asked for credentials, so a rate-limited actor costs the provider nothing; its outcome is still reported in the machine's last check, after the §9.3 checks, and a join refused after minting has spent its token. For any other join it is taken in that last check.
- `call_full` and `video_limit` (§7.3, both `409`) are in the error registry of `ofscp-core` and of the server.
- **SFU sections:** an offer to `"sfu"` that sends on more than 8 sections (counting bundle-only sections, which carry media though their port is 0: a port-0 section counts unless no `a=group:` line lists its mid, so the count never falls below what str0m negotiates however the group lines are written) is refused with `bad_request`, and only one section per `source` is forwarded (*How it forwards*). A receiver's keyframe requests reach a sender at most once a second per section.


## Delivery

As built so far: stages 1 to 3, and stage 4a. Discovery advertises `mesh` once calls are switched on and an ICE provider is configured, and never `sfu`, even when the SFU is configured. Direct calls answer `not_found`, and `GET /api/dms/{dmId}/call` answers `404` to a signed caller.

**Stage 4a (built): the forwarding unit, behind an internal switch.** The `calls::sfu` module forwards media between the participants of an `sfu` call, with the §9.5 enforcement, the host's renegotiation and its `tracks` labels (*How it forwards*). Production never hands it out: channel calls are `sfu` only when the provider is built with `AppStateBuilder::sfu_topology(bind)`, a test seam with no environment variable, which binds the UDP socket at `bind` and adds `sfu` to the call policy without advertising it. `CALLS_SFU_GUEST_PORT` (default 24000) is read and validated but not yet bound. Stage 4b switches it on: simulcast, the egress budget and monthly ceiling, binding `127.0.0.1:CALLS_SFU_GUEST_PORT`, the `jkbase.toml` L4 port, and advertising `sfu`.

1. **Gate:** the refusals above, the `call` summary on call channels (always `inactive`), and the §9.6 `CallSummary` and `CallsCapabilities` in ofscp-core. Production conforms from here on.
2. **Core:** the machine, hub, call commands, events, snapshot routes, a live `call` summary, suspend/resume, access loss, the mesh relay, and the ICE provider (Cloudflare and coturn). `mesh` is advertised once calls are switched on and a provider is configured.
3. **Moderation:** `call:*` actions, the participant routes (mute, deafen, remove, move), and `call/end`.
4. **SFU:** str0m forwarding, enforcement and simulcast. Tests use real str0m peers over loopback UDP. 4a (built) is the forwarding unit behind `sfu_topology`; 4b adds simulcast and the egress limits and advertises it.
5. **Direct calls** (§9.7): after the DM model lands (docs/decisions/0036-direct-messages.md; contacts, blocks and consent in 0030). Ringing, `call.ring` on authenticate, and ring, missed and ring-ended pushes.

## Testing

- The machine is unit-tested exhaustively: join order, one call per actor, swap and resume, video caps, every end reason.
- The hub and commands are tested over real WebSockets against a real rhypedb, as the existing ws tests are.
- The SFU is tested with str0m client peers over loopback UDP that send RTP. The tests check forwarding, mute and flag enforcement, renegotiation on join and leave, and simulcast layer choice, including a receiver whose measured bandwidth is far below its budget (the shared-NAT case), which must step down cleanly. Stage 4a's tests: `tests/calls_sfu_media.rs` drives the sans-IO core directly with a test rig in place of the hub (forwarding, every §9.5 flag including a stop the receiver never answers, re-offers and labels, a reload's new connection, one section per source, keyframe rate limits, cleanup, unanswered and undelivered offers); `tests/calls_sfu.rs` runs the same peers end to end over WebSockets against a provider built with `sfu_topology`, validating every host signal against `ws/call-signal-event.json`; `tests/calls_sfu_enforce.rs` does the same for §9.5 through the real hub: a `call.update` mute, a self-muted presenter whose screen audio still flows until a server mute (ofscp#75), a moderator's server mute and server deafen, and an oversized offer.
- The ICE providers are tested against a local HTTP stand-in for Cloudflare's API (request shape, the token never logged, a failure is an error) and the coturn scheme against RFC-style vectors. A provider hosting calls through that stand-in (`AppStateBuilder::cloudflare_client`, a test seam with no environment variable) shows that a failed mint answers `call.join` with `service_unavailable` and changes nothing.
- Responses and events are validated against the spec's JSON Schemas (`call.json`, `call-session.json`, `ws/call-*.json`).
