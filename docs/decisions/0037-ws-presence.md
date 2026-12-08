# 0037: Real-time presence over the WebSocket

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §7.5 *Real-time presence*, §6.1 *Visibility policy*, §6.4
  *Presence endpoint*, the §12 line "Support real-time presence over
  WebSocket" (spec main 682e3a1); the presence subscription cap,
  lost-conn/ofscp#66 (spec main 460bb99); schemas `ws/presence-*.json`,
  `presence.json`, `defs/identity.json` (`UserRef`).

Decision 0009 built presence over REST, deriving online/offline from the
`Liveness` seam. Decision 0010 made the WebSocket hub that seam and left
the presence commands answered as unsupported. This record makes
`presence.subscribe`, `presence.unsubscribe` and `presence.set` real, and
pushes `presence.update` whenever what a subscriber may see changes.

## Decisions

### One code path for REST and WebSocket

`profiles/presence.rs` owns presence. `Profiles::presence_view` reads a
subject's stored presence, privacy settings and liveness once;
`Profiles::shown_to` decides what one viewer sees of it, through the same
`privacy::Policy::admits` as every §6.1 surface. `GET
/api/users/{userRef}/presence` is `presence_view` followed by `shown_to`,
and so is every `presence.update` and snapshot. The two surfaces cannot
disagree for the same viewer, as §7.5 requires.

`PUT /api/me/presence` and `presence.set` both call
`Profiles::set_presence` (validate, store, notify). The subjects
`presence.subscribe` accepts are exactly those `Profiles::hosted_subject`
returns, which the REST viewer endpoints use to decide their `404`.

### No schema change

The `Presence` type already has `last_seen`. When a user's last
connection ends, `ProfileStore::record_last_seen` sets it. A user who
never set a presence gets a row holding the defaults (`online`, no status,
no metadata). That row reads exactly as no row does, plus `lastSeen`.

### Subscriptions live in the registry

Presence subscriptions are connection-scoped, like channel subscriptions.
The registry keeps them per connection and indexes them by subject
(`ws/registry_presence.rs`); a connection's subscriptions go when it
closes. Each subscription remembers the presence it was last sent.

### The fan-out: per-subject turns, coalesced, deduplicated

A subject's presence is fanned out when it may have changed for some
viewer:

- `presence.set` or `PUT /api/me/presence`;
- a successful `authenticate` of the subject (they are online; an explicit
  `away`/`dnd` is kept, since it is stored and only shown while
  connected);
- the end of the subject's last connection (`lastSeen` stored first),
  whether by close or heartbeat timeout;
- `PUT /api/me/privacy` by the subject;
- a membership change of the subject or of a subscriber (the
  `sharedGroups` tier): joining, leaving, being removed, a role change,
  and the deletion of a group they were in;
- the subject's account being disabled;
- the periodic re-check (`recheck_interval`, `Hub::recheck_forever`).

Membership changes come from the groups module's `MembershipListener`,
which `HubPresence` implements, not from the bounded `AccessChange`
broadcast that re-checks channel subscriptions. A group's deletion ends
every membership and names each member only to the listeners (in pages,
far more than the broadcast buffers); the broadcast carries only the
deleted group's channels. Each named member's own presence, and every
presence they subscribe to, is fanned out again.

### Online means a confirmed connection

The handshake registers a connection before its last checks (a key
revoked while it verified, a federation denial that landed meanwhile), so
that revocations can reach it. Registered is not online: the registry
counts an actor's *confirmed* connections, and the handshake confirms one
only as it sends `authenticated`, under the registry lock. Liveness, and
whether a closing connection was the actor's last, count confirmed
connections only. So a handshake that fails after registering never shows
its actor online, sends no `presence.update` and stores no `lastSeen`.

Every computation of a subject's presence takes that subject's *turn* (an
async mutex), reads the state only once it holds the turn, and delivers
before giving it up. This covers both fan-outs and snapshots. Every
change is committed before its fan-out is requested. So a connection gets
one subject's updates in the order they were computed, and the last one
reflects the latest state. A fan-out requested while another for that
subject is still waiting adds nothing, because the waiting one has not
read the state yet. So at most one waits and one runs per subject, and at
most 16 run at once across subjects.

A subscriber whose view did not change is sent nothing. That covers a
second connection opening, a non-last one closing, a repeated
`presence.set`, and a privacy change that leaves a viewer's view as it
was. `presence.update` means "a subscribed user's presence changed"
(§7.5), so re-sending an unchanged value adds nothing. It also lets every
trigger above fan out unconditionally: a race between two connections of
one actor can never lose the transition to online.

### Privacy changes re-send (conservative reading)

§7.5 requires that every `presence.update` is filtered. It does not say
what a subscriber should see after the subject changes who may see them.
We re-evaluate at once: `PUT /api/me/privacy` fans the subject out, so a
viewer who lost visibility is sent the uniform offline presence right
away, and one who gained it gets the real presence. Otherwise a viewer
just denied would keep showing the last real presence until the next
change, which is what the denial was meant to stop. Group membership
changes are handled the same way (above). The periodic sweep is
the backstop for any visibility change nobody reports. Today that means
contacts: the `Contacts` seam (`NoContacts` until §6.7 lands) has no
change feed.

### Failing closed

If a fan-out cannot read the presence or evaluate the policy, it retries
after 1 s and 2 s. If it still fails, the viewers it could not evaluate are
sent the uniform offline presence, which is never a leak. The next
successful fan-out, at the latest the periodic sweep, sends the real
value. A snapshot that cannot be read is reported in a
`service_unavailable` error naming the users in `details.users`, as
listed (like every refusal); they stay subscribed and get their next
change. A presence command that finds the profiles gone (the provider is
shutting down) is answered `service_unavailable` too, with its
`correlationId`: every command gets an answer (§7.1).

### Subjects that stop being subjects

`Profiles::presence_view` returns nothing for a subject that is no longer
an active account (disabled, or gone), and REST answers that `404`. The
fan-out then sends each subscriber the uniform offline presence (once:
not if that is what it last sent) and ends every subscription to the
subject; a snapshot that finds it so does the same for its connection,
which closes the race with a subscribe that looked the subject up just
before. Disabling an account announces a `Revocation` of every key, and
`HubPresence` turns that into a fan-out of the subject, so its
subscribers learn at once. A later `presence.subscribe` refuses the user
`not_found`, as REST does.

Accepted behaviour: a subject disabled between the `presence.subscribed`
ack and its snapshot leaves the client with an ack naming the user, then
the uniform offline presence as its snapshot, and the subscription ends
without a further event. §7.5 has no event for a subscription the
provider ends, and the client sees exactly what it would have seen had
the subject been disabled a moment after the snapshot. A later
`presence.subscribe` then answers `not_found`.

### Commands

- **`presence.subscribe`:** every entry must match the `UserRef` schema
  (`^[a-z0-9_-]{3,32}@[a-z0-9.-]+(:[0-9]{1,5})?$`); a command with one
  that does not (a bare handle, a user URI, uppercase) is `bad_request`
  as a whole (§7.1: a command whose data does not match its schema).
  Unlike a REST `{userRef}`, no short form can arrive. The pattern is
  looser than a canonical actor, so each entry is converted to canonical
  form (§2.2: `bob@b.com.` and `bob@b.com:443` are `bob@b.com`) and the
  list deduplicated by actor; an entry that matches the pattern but names
  no actor (a host that is no DNS name, a bad port) is refused like an
  unknown user. In order, the provider sends:
  1. the `presence.subscribed` ack, listing the accepted users as canonical
     actors (the `UserRef` form). It is delivered under the registry lock,
     so no update for them can precede it;
  2. one snapshot per accepted user;
  3. one `not_found` (`404`) error naming every refused entry *as listed*
     in `details.users`, so the client can match them even when they are
     malformed.

  Refused entries are another provider's users, unknown, disabled or
  pending local handles, and entries that name no actor. If none is
  accepted, only the error is sent. An empty or malformed `users` is
  `bad_request`.
- **`presence.unsubscribe`:** idempotent. Its entries are checked against
  the same schema (`bad_request` otherwise). The ack lists every entry
  that names an actor, canonical, whether it was subscribed or not. An
  entry that names no actor could not have been subscribed, and is left
  out.
- **`presence.set`:** the `PUT /api/me/presence` body, decoded the same
  way. `offline` and a missing `availability` cannot be decoded, and a bad
  status fails validation: each is `bad_request`. §7.5 defines no
  acknowledgement, so success is silent; the actor's own connections see
  the change only if they subscribe to themselves. It is a local-account
  operation, as the REST route is, so a remote actor's direct-WS
  connection gets `forbidden`.

### Remote viewers

A remote actor's direct-WS connection (§8.5) may subscribe to this
provider's users. The viewer is its full `(handle, domain)` actor (security
requirement 1), checked against the lists and tiers like any other.
`bob@b.com` never matches local `bob`. Remote subjects are refused
`not_found`: there is no provider-to-provider presence relay in v0.1.

### Limits

`Limits::max_presence_subscriptions` (default 1,000 per connection),
separate from the channel cap. §7.5 defined no presence cap when this was
built; we asked the spec oracle (Q114), it was accepted as a spec gap,
and the answer is now spec text: lost-conn/ofscp#66, merged as spec main
460bb99 (§7.5 *Presence subscription cap* and *Oversized
`presence.subscribe`*). We implement it as written:

- The cap counts distinct subjects in canonical form: two spellings of
  one actor count once, and a user the connection already subscribes to
  does not count again.
- Only users that would not be refused `not_found` count. A user the
  visibility policy hides is not refused: it is subscribed, shown the
  uniform offline presence, and counts, so the limit reveals nothing
  about the policy.
- All or nothing. If the accepted users not yet subscribed would pass the
  cap, nothing is subscribed and the one answer is `subscription_limit`
  (`409`, with the `correlationId`): no `presence.subscribed`, and no
  `not_found` for refused users, even when some were refused.
- Early refusal: after the schema check and before resolving anyone, a
  list holding more distinct entries than the whole cap is answered the
  same way. Entries are compared as exact strings, so here two spellings
  of one actor count twice, and refused or already-subscribed users
  count too. The spec allows this even where the full count would have
  let the command through.
- We convert non-canonical spellings rather than reject them (§2.2's
  other option, which would be `bad_request` before the cap).

The per-connection command rate limit bounds `presence.set`, and the
coalescing above bounds the fan-out work per subject.

## Consequences

- Presence subscribers get updates without polling, filtered exactly as
  REST would filter them.
- Presence for a subscribed subject can be stale for at most one sweep
  interval after a visibility change nobody reported (contacts, until
  their module reports changes).
- Decision 0010's follow-up "Presence (with `presence.update` on connect
  and disconnect)" is done.
