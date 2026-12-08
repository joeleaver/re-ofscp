# 0028: Real-time presence over the WebSocket

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §7.5 *Real-time presence*, §6.1 *Visibility policy*, §6.4
  *Presence endpoint*, the §12 line "Support real-time presence over
  WebSocket" (spec main 682e3a1); schemas `ws/presence-*.json`,
  `presence.json`.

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
  `sharedGroups` tier), through `Hub::access_changed`;
- the periodic re-check (`recheck_interval`, `Hub::recheck_forever`).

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
changes are handled the same way (`AccessChange::Actor`, for the actor's
own presence and every presence they subscribe to). The periodic sweep is
the backstop for any visibility change nobody reports. Today that means
contacts: the `Contacts` seam (`NoContacts` until §6.7 lands) has no
change feed.

### Failing closed

If a fan-out cannot read the presence or evaluate the policy, it retries
after 1 s and 2 s. If it still fails, the viewers it could not evaluate are
sent the uniform offline presence, which is never a leak. The next
successful fan-out, at the latest the periodic sweep, sends the real
value. A snapshot that cannot be read is reported in a
`service_unavailable` error naming the users in `details.users`; they stay
subscribed and get their next change.

### Commands

- **`presence.subscribe`:** entries are read as strings and resolved like
  a REST `{userRef}` (bare handle, actor, or user URI; deduplicated by
  actor). In order, the provider sends:
  1. the `presence.subscribed` ack, listing the accepted users as canonical
     actors (the `UserRef` form). It is delivered under the registry lock,
     so no update for them can precede it;
  2. one snapshot per accepted user;
  3. one `not_found` (`404`) error naming every refused entry *as listed*
     in `details.users`, so the client can match them even when they are
     malformed.

  Refused entries are another provider's users and unknown, disabled,
  pending or malformed local handles. If none is accepted, only the
  error is sent. An empty or malformed `users` is `bad_request`.
- **`presence.unsubscribe`:** idempotent. The ack lists every entry that
  names an actor, whether it was subscribed or not. An entry that names
  no actor could not have been subscribed, and is left out.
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

`Limits::max_presence_subscriptions` (default 1,000 per connection). It
works like the channel cap (decision 0010, lost-conn/ofscp#29). Only
accepted users count, all or none. A command naming more distinct users
than the whole cap is answered `subscription_limit` before any lookup,
and past the room left nothing is subscribed and that is the one answer.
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
