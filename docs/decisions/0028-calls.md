# 0028: Real-time calls (§9), mesh and SFU

**Status:** accepted, being built in stages (see *Delivery*). Spec: `ofscp` main 682e3a1 (§9 came in ofscp#62, `callLimit` in ofscp#63).

## Decision in one paragraph

re-ofscp hosts calls in both topologies. A call is **live state held in memory** by the `re-ofscp` process: no schema, no rows. A pure state machine (`calls::state`) decides every join, leave, update and moderation step and returns the events it causes. A thin async shell applies the machine's output to the WebSocket registry, runs its timers, and owns the media plane. The **SFU runs in the same process**: a [str0m](https://github.com/algesten/str0m) forwarding unit driven over one UDP socket. **TURN is embedded too**, and its credentials are checked against the live participation, so they die with it. Each topology is advertised in `capabilities.calls` only when its infrastructure is configured. With neither configured, the provider advertises no calls and gives the §9.1 refusals. That's the state production is in until the UDP ingress exists.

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
                one-call-per-actor, suspend/resume, video caps, moderation  (no I/O, no clock)
  events.rs     the machine's output: Emit { audience, event } values
  hub.rs        async shell: one Mutex<State>, applies output to the ws Registry, timers
  commands.rs   the call.* WebSocket commands -> machine
  routes.rs     REST: snapshot reads, moderation
  ice.rs        iceServers for a session (STUN, TURN with per-session credentials)
  sfu/          str0m forwarding unit: socket loop, per-participant Rtc, router, simulcast
  turn/         embedded TURN server
```

**Ordering.** §9.3 requires `call.participant joined` to reach the other participants before any `call.signal` from the new session. Both go through each connection's single outbound queue (`ConnShared::deliver`). The join's events are queued while the state lock is held, before the `call.joined` ack is sent to the joiner. A connection's commands are handled one at a time, in order, so any signal from the new session is handled after its join has finished queueing those events. That holds whether the signal goes to a peer or to `sfu`, and whether or not the client waited for the ack (a channel call's id is already public in the channel's summary). So at every peer, every signal the joiner sends is queued after the event.

**Audience** (§9.8). Channel-call events go to the channel's subscribers (registry topic `channel:{id}`) plus every participant's connection, de-duplicated per connection. Direct-call events go to every authenticated connection of either participant (`send_to_actor`). `call.signal` goes to the one bound connection of `to`.

**Timers.** These are the suspend grace (15 s, inside the spec's 30 s cap) and the ring timeout (`ringSeconds`). Each is a tokio task holding `(call id, session, generation)`. When it fires, it asks the machine to end the participation only if that generation still holds, so a resumed or replaced participation is never ended by a stale timer. The machine takes `now` as an argument, like everything else (decision 0011's rule, though this code is in the server).

**Access.** A join checks the channel exactly as a subscribe does (`groups::access::can_read_channel`), then the `call:join` channel action. That action falls back to the group's entry, and when both omit it, to read access (§9.6). When the registry reports an `AccessChange`, the hub re-checks each participant of the affected group's calls, and a participant who can no longer read the channel, or no longer holds `call:join`, ends with `reason: "access"` (§9.3). That covers the same events that end subscriptions (§7.1, *Losing access*; security requirement 5). Deleting a `call` channel ends its call with `ended` (§5.5).

**Capability gate.** `CallsConfig` decides what discovery advertises, and the same value gates the behaviour. Without `calls`:
- `POST …/channels` with `type: "call"` answers `400`.
- The five call commands are standard commands answered with `bad_request` (they join `STANDARD_COMMANDS`).
- The call REST routes are not mounted, so they answer `404`.

**Command decoding.** `ofscp-core` checks each call command's shape while decoding (§9.3 step 1), so a malformed one is `bad_request` before any lookup:
- A present optional member must hold a value; a `null` is refused, never read as absent.
- `sdp` and a track's `mid` must not be empty.
- `to` beside a channel target is allowed, as `ws/call-join.json` leaves it unconstrained, and ignored (§9.7 gives it a meaning only for a direct call).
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
- *Crypto backend:* `rust-crypto` (pure Rust DTLS/SRTP). This keeps the jkbase Rust buildpack free of a C toolchain (aws-lc-sys). We'll revisit if profiling shows SRTP cost matters at our caps.

**In process, not beside it.**
- jkbase launches one binary per app, and the guest VM binds loopback only. An L4 port is forwarded to `127.0.0.1:guest_port`.
- A separate SFU process would need its own control channel to the call machine (who may send, who is muted, track labels) and its own lifecycle under jkbase.
- In process, the router reads participant state straight from the machine. Enforcing `muted`, `serverMuted`, `serverDeafened` and the `camera`/`screen` flags is then a lookup, not an RPC.
- The media loop runs on its own tokio task and socket, so a burst of media doesn't stall HTTP. If one process ever can't carry the media load, the `sfu` module's boundary (commands in, signals and stats out) is where it would split.

**How it forwards.**
- Each participant has one `Rtc` in ICE-lite mode with a host candidate at the public address (`CALLS_SFU_PUBLIC_ADDR`). The client offers to `"sfu"`, and the host answers.
- When the set of forwarded tracks for a client changes, the host sends its own `offer`. The host is impolite and the client polite (§9.4).
- Each forwarded media section is labelled with its source `session` in the host's `tracks`.
- The router drops audio from a participant who is muted, server-muted or server-deafened. It sends no audio to a server-deafened participant. It drops a camera or screen track whose flag is false (§9.5).
- **Simulcast** is advertised when enabled. The router forwards one layer per receiver: the highest that fits under the receiver's bandwidth estimate. It switches only at a keyframe, asking for one with PLI when it switches. A receiver can't yet pick a layer itself; the spec leaves that to future work (§13).

### ICE servers and TURN

**What `iceServers` holds.** Every session gets `iceServers` (§9.4): STUN, plus TURN with credentials scoped to `(participant session, call)`.

**Embedded rather than coturn.** The credentials are checked against the **live participation**: the username names the session, and the embedded server's auth handler asks the call machine whether that session is still a participant (active, or suspended within its grace). They stop working when the participation ends, which is the §9.9 SHOULD met exactly. coturn's time-limited REST credentials can only be given a fixed lifetime, so a long call would need a long TTL. Embedding also keeps one binary.

**Wire format.** The username and password follow the TURN REST convention (`expiry:session`, HMAC with `CALLS_TURN_SECRET`), so an external TURN server can stand in when it's configured instead.

**TCP/TLS on 443** (§9.4 SHOULD). This needs a TCP L4 listener, which jkbase does not have yet. Until it does, a client on a network that blocks UDP can't reach media, and we say so in `CONFORMANCE.md`. It's raised to the master as a platform ask.

## Infrastructure (jkbase)

- **UDP:** `jkbase l4` forwards one public UDP port per `[l4.<name>]` stanza to `127.0.0.1:<guest_port>` in the VM. Clients appear to come from one alias address, one source port per flow. That's fine for ICE-lite: str0m keys peers by ICE credentials, and the STUN-mapped address echoed back is the alias, which the client ignores in favour of our host candidate.
- **Egress:** the L4 plane clamps egress to 1–3× ingress per flow. An SFU sends each receiver up to N−1 streams, so it needs the admin-granted per-port egress ceiling that the L4 design describes. That needs Joe.
- **Ports:** one port for the SFU. One port for TURN, plus a relay range (one relayed address per allocation). Pinned with `jkbase l4 pin`.
- **Config:** each of these is configuration. Production advertises a topology only once its ports are live, so every merge conforms.

## Limits and abuse (§9.9)

- **`call.signal`:** a per-participant token bucket of burst 100 and 50/s. That allows 50 in any one second and well over 20/s sustained. A signal is capped at 128 KiB (the floor is 64 KiB). Signals bypass the connection's general command bucket, which is sized for chat traffic, not ICE trickle bursts.
- **Joins, updates and declines:** a per-actor bucket of burst 10 and 1/s.
- **Rings:** per caller (burst 5, 1 per 10 s) and per caller–callee pair (one ringing at a time).

## Delivery

1. **Gate:** the refusals above, the `call` summary on call channels (always `inactive`), and the §9.6 `CallSummary` and `CallsCapabilities` in ofscp-core. Production conforms from here on.
2. **Core:** the machine, hub, call commands, events, snapshot routes, a live `call` summary, suspend/resume, access loss and the mesh relay. `iceServers` comes from configuration. Calls stay unadvertised until ICE is configured.
3. **Moderation:** `call:*` actions, the participant routes (mute, deafen, remove, move), and `call/end`.
4. **SFU:** str0m forwarding, enforcement and simulcast. Tests use real str0m peers over loopback UDP.
5. **TURN:** embedded, with participation-scoped credentials.
6. **Direct calls** (§9.7): after the DM model lands (docs/decisions/0036-direct-messages.md; contacts, blocks and consent in 0030). Ringing, `call.ring` on authenticate, and ring, missed and ring-ended pushes.

## Testing

- The machine is unit-tested exhaustively: join order, one call per actor, swap and resume, video caps, every end reason.
- The hub and commands are tested over real WebSockets against a real rhypedb, as the existing ws tests are.
- The SFU is tested with str0m client peers over loopback UDP that send RTP. The tests check forwarding, mute and flag enforcement, renegotiation on join and leave, and simulcast layer choice.
- Responses and events are validated against the spec's JSON Schemas (`call.json`, `call-session.json`, `ws/call-*.json`).
