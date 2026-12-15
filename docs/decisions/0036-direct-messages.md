# 0036: Direct messages

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §7.4 (DMs: `dmId`, source of truth, sending, conversation
  pointers, listing, single message, real-time, resume, reactions,
  replies, typing, edits and deletes), §8.3 (DM federation transport),
  §7.7 (DM read-marker scopes), §10.3 (DM push), §9.7 (direct calls build
  on this); lost-conn/ofscp#60 (resume, single message), #63
  (`dm.reaction.messageId`)
- **Security requirements:** 1 (identity is `(handle, domain)`), 3
  (outbound rules), 9 (blocking and consent: decision 0030)
- **Replaces:** the "DMs are not built" notes of decisions 0010 and 0024

## Context

The wire types have long been in `ofscp-core` (`wire/dm.rs`, `dm.rs`,
`ws/event.rs`); the provider had no DM routes. This record covers the
whole of §7.4 and §8.3 on this provider. Consent and blocking are decision
0030; every DM delivery passes its `DmGate`.

The code is in `crates/re-ofscp-server/src/dms/`. It reuses the channel
message log (`messages/`, decision 0017) through a *scope*.

## A conversation is a log scope

On this provider, a `dmId` has exactly one set of messages: those stored
here under it. When the counterparty is remote, they are the messages the
local user received; when both are local, they are both directions. Either
way every message of the set is in the participants' "full view the
queried provider can serve" (§7.4), and they share one cursor space. That
is exactly a channel's timeline, so a DM conversation is a log in the same
tables, keyed by its `dmId` where a channel uses its channel id:

- `ChannelLog`, `Message`, `TimelineEvent`, `Reaction` and
  `MessageTally` rows of a DM have `channel_id = dmId` and
  `group_id = ""` (`messages::DM_GROUP`). A `dmId` (`dm_` + 64 hex) can
  never equal a channel id, and no group has an empty id, so no channel or
  group query ever meets a DM row. **No migration**: no field changes;
  only the meaning of `channel_id` widens ("a channel id or a `dmId`"),
  which the schema comments say.
- DM logs are never closed: there is no "delete conversation" in v0.1.
- Positions, the pending create, ordinals (for exact unread counts,
  §7.7), replies' and reactions' sequences, the edit/delete events and
  their positions, tombstones, paging and resume all work unchanged.

`messages` therefore takes a `Scope`: `Channel { group_id, channel_id }`
or `Dm { dm_id }`. The write path (`write_new`, `write_taken`, edits,
deletes, reactions), the reads (history, single, replies, reactions) and
replay take a scope; only the access checks and the fan-out differ, and
those stay with each caller: `messages::ops` keeps the channel checks
(§11.3, permissions), `dms` does the participant and consent checks. The
`Fanout` seam takes the scope; the hub delivers a channel scope to
readers as today and a DM scope as below.

## New rows (`schema.rhype`, new types: no migration)

- `DmPair`: `dm_id` (`@unique`), `a`, `b` (the canonical participants,
  sorted). Written the first time this provider accepts a delivery,
  pointer or other request that proves the pair, never changed. It makes
  "who is the counterparty of this `dmId`" one lookup instead of a scan.
- `DmEntry`: one local user's view of one conversation. `key` =
  `"{owner} {dmId}"` (`@unique`), `owner` (`@indexed`), `dm_id`
  (`@indexed`), `peer` (the counterparty, canonical), and:
  - `received_id`, `received_at`: the newest message delivered to the
    owner here and when this provider stored it (µs), or `""`/`0`;
  - `received_seq`: that message's position in the log, or `0` (none,
    or an entry written before it was kept: absent on old rows, read as
    `0`, so no migration). It lets a late retry be told from a newer
    delivery even after the log no longer holds the named message;
  - `sent_doc`, `sent_at`: the conversation pointer's cached
    `lastMessage` (the canonical `Message` JSON) and when this provider
    stored it, or `""`/`0`;
  - `pointer`: 1 once the owner has a conversation pointer;
  - `consent`: `accepted`, `request` or `declined` (decision 0030), and
    `consent_at` (µs), when this provider last changed it. An accepted
    contact settles the entry when it is read (decision 0030 *Contacts
    settle a DM's consent*): a `request` entry becomes `accepted`, and a
    `declined` one does too only if the contact was accepted after the
    decline (`consent_at`). Contacts are timed in whole seconds, so a
    decline in the same second as the acceptance stands, and so does a
    decline whose time is unknown (`consent_at` = 0, an entry written
    before the time was kept), since the contact cannot be shown to be
    later;
  - `updated_at` (µs): the newer of the last delivery and the last
    pointer write; the listing's order;
  - `rev`: a fresh id on every write, so each write is a compare-and-set
    on it (an entry is written by deliveries, pointers, accept and
    decline, and guest upgrades).

A `DmEntry` is listed when it has a received message or a pointer. One
that is not listed can still hold a consent state (e.g. one a guest
merge carried over), which the gate reads.

## Who is a participant (§7.4 *Non-participants answer as unknown*)

`dms::participants` decides, for a caller and a `dmId`:

1. A `DmPair` for the `dmId` naming the caller: participant, with that
   counterparty.
2. Otherwise, a local caller's `DmEntry` under the `dmId` whose `peer`
   derives it with the caller (a pointer to a remote actor, or a message
   received from one): participant, with its `peer`.
3. Otherwise, a local user `u` (active, not the caller) with
   `dmId == derive(caller, u)`: participant. Found by deriving over every
   active local account (one SHA-256 each), the way §7.4 *Sending*
   describes; a hit writes the `DmPair`. A miss is cached in memory for
   60 s (bounded, 10,000 entries; full, it caches nothing more until
   entries expire), so repeating one unknown id costs one scan per
   minute. The cost: a user registered within a minute of a miss for one
   of their conversations is found only when it expires. The caller is
   never `u` (a self-DM is not a conversation: `400` on writes, unknown
   on reads).

   The cache is keyed on `(caller, dmId)`, so it does nothing against a
   caller who sends a fresh random `dmId` each time: every one would scan
   the whole account table. **Derivations are therefore rate-limited**,
   with the same token buckets (`ratelimit::RateLimiter`) as the DM writes
   and federation ingest: each derivation takes a token for the caller
   (burst 10, 30 a minute) and, for a remote caller, one for their
   provider (burst 50, 150 a minute, all its users together), both or
   neither, *before* the scan. A hit (which writes the `DmPair`, so it
   never scans again) and a database fault give the tokens back, so only
   misses are counted. Out of tokens, the lookup answers `429` with
   `Retry-After` (problem+json, `too_many_requests`), as every other limit
   here does, before any account is read. `429` tells the caller nothing
   about the `dmId`: it is answered before the lookup, whatever the id.
   A legitimate caller rarely derives at all: a conversation that had a
   message has a `DmPair`, and a local user's own conversations have
   entries (steps 1 and 2).

   *Considered instead:* an in-memory index from every derived `dmId` to
   its pair. Remote callers are unbounded, so it cannot be precomputed,
   and caching what was computed is what the miss cache already does;
   the bucket bounds the work directly, with existing machinery.
4. Otherwise: not a participant, answered exactly as an unknown `dmId`
   (`404`, `not_found`, omitted), on every surface the spec lists.

When `to` is given, the check is the spec's: `to` is an active local user
and `dmId == derive(author, to)`; otherwise `400`.

**Guests are never federated** (§4.8; decision 0030 *Guests*): for a
remote caller, a local guest is never resolved as recipient or
participant, neither through `to` nor by derivation. A delivery naming
one is `400` (as an unknown recipient), and reads answer as for an
unknown `dmId`. A guest's pointer `PUT` whose `with` is remote is `403`
`forbidden` ("guest accounts are not federated").

## Sending (§7.4 *Sending*, §8.3)

`POST /api/federation/dms/{dmId}/messages`, user-signed, local or remote
author; the single send path. Order of checks:

1. The body's head (`clientMessageId`, required for a DM, and `to`):
   `400`. A `type` in the body is ignored; the stored type is `message`.
2. The recipient: `to` checked, or found by derivation (above); failing,
   `400` (inbox poisoning). The author as recipient: `400`.
3. Duplicate lookup on `(author, dmId, clientMessageId)`: `200` with the
   existing message. It comes before the body's and the reply checks,
   as §7.1's order has it and §7.4 *Sending* says.
4. The body (`400`), the reply checks (below) and the attachments (§5.8,
   through `messages::uploads`).
5. The federation policy (§8 *Authorization*). For a remote author it is
   applied earlier than this list, by the signature layer, which answers
   a signer from a denied provider `403` `federation_denied` before
   verifying anything; that answer depends only on the signer, so its
   place reveals nothing. A local author needs none.
6. Consent (`DmGate`, decision 0030): `403` `dm_refused` /
   `dm_request_pending`, in the order §6.9 *Delivering a DM* gives.

The gate and the write run under the conversation's lock (one per
`dmId`, in-process), so concurrent requests cannot both pass the request
limit here; across processes two deliveries may both pass the limit's
check, which overshoots it by at most the number of processes. The
limit counts the author's messages in the conversation's log (its
`MessageTally`), not deliveries the entry recorded: a delivery whose
entry write failed still counts, so a failing record cannot reopen the
limit. The tally counts every message the author has in the log, so
messages sent before a decline-then-reaccept are counted too; the
conservative reading. After the write, still
under the log's lock and before `dm.message` goes out
(`messages::AfterWrite`): the recipient's `DmEntry` records the delivery
and the consent the gate decided, and if that created the entry or
changed its consent the recipient gets `dm.conversation` first (§6.9);
if the author is local too, the author's `DmEntry` records it as their
pointer (cached `lastMessage`, consent `accepted`: writing is consent)
and the author gets `dm.conversation`. A failure to record the delivery
is logged; the message is stored and announced anyway, and a retry of
the send (a duplicate) records it, unless the entry already records
that message or a later one (a newer position in the log, `received_seq`;
for an entry without it, a named message the log no longer holds counts
as later), so a late retry never moves the entry back, and a delivery
never replaces a later message with an earlier one. Answer
`201` with the stored `Message`, or `200` for a duplicate, each with its
`clientMessageId`. The provider forwards nothing: §8.3 makes the client
deliver to the recipient's provider, so DMs add **no outbound request
path** (the Web Push of §10.3 uses the existing push sender and its
rules, *Read markers and push* below).

Rate limit: writes (sends, edits, deletes, reactions, pointers, accept,
decline) per actor (60 at once, 120 a minute), and a remote author's
also per provider (600, 1,200), `429` with `Retry-After`. The provider's
token is taken first and given back if the actor's check then fails, so
one actor's flood does not drain its provider's budget.

### Replies (§7.4 *Replies*)

`reference.type` other than `reply`: `400`. `reference.provider` absent or
this provider: `reference.id` must be a message of this conversation held
here (`400` otherwise). Naming another provider: it must be the home
authority of one of the two participants (`400` otherwise), and the
parent is not looked up. A stored reference keeps a foreign `provider`;
one naming this provider is stored without it (it means the same, §7.2).
Reply sequences: a reply to a parent held here takes its parent's reply
counter; one to a foreign parent is a top-level row with
`parent_id = ""` and the reference kept in the doc, and is listed by
`…/replies?provider=…` through a `foreign_parent` key
(`"{dmId} {provider} {messageId}"`, `@indexed` on `Message`; new optional
field, absent on old rows: no migration).

## Conversation pointers (§7.4)

`PUT /api/me/dms/{dmId}` `{with, lastMessage?}`, signed local-account.
Every `400` check first, in the spec's terms: `with` byte-for-byte
canonical (compare the raw string with the parsed actor's rendering),
not the caller, `dmId == derive(caller, with)`; `lastMessage`, if
present, a valid `Message` authored by the caller, whose
`reference.provider` is kept even when it names this provider. Then the
federation policy for `with`'s provider: `403` `federation_denied` (`503`
while the policy is not loaded). Then the caller's `DmEntry` is written (`sent_doc`/`sent_at`
only when `lastMessage` is present; `updated_at` always), consent becomes
`accepted` (writing to someone is consent, 0030), and `dm.conversation`
goes to all of the caller's connections. `200` with the
`DmConversation`. Idempotent.

## Listing and reading

- `GET /api/me/dms`: the caller's listed `DmEntry`s by `activity`,
  newest first, opaque cursors (`d{…}`), §7.2 paging. Each is a
  `DmConversation` with `participants` (the owner and `peer`, sorted),
  `updatedAt`, and `lastMessage` = the newer by *stored* time of the
  received message (read live, so an edit or delete shows) and the cached
  sent message; a tie goes to the received one. The consent state (§6.9,
  decision 0030) is the top-level `consent` field the spec now defines;
  no metadata object and no schema route are needed. Entries whose `peer`
  does not derive their `dmId` with the owner are skipped (§7.4 MUST).
  The owner's entries are read whole, sorted in memory (by `updated_at`,
  then `dmId`) and paged with the group lists' cursors
  (`groups::paging`), as the other per-user lists are; a user's list is
  bounded by the conversations they take part in. Only the page's own
  entries are then settled against contacts and turned into
  `DmConversation`s (a message read each), so a request's work is
  bounded by its page size, not by the length of the list.
- `GET /api/dms/{dmId}/messages`: the log's history, §7.2 shape and
  cursors, with each message's reactions inlined (§7.4 makes that a
  MAY; CONFORMANCE Y8): a `reactions` array of `Reaction`s ordered by
  `createdAt` (then by when they were stored), omitted when there are
  none. A message with more than 50 reactions carries none inline, and
  the client reads them from `…/reactions`; the cap keeps a page's size
  bounded. Single-message reads (`…/{messageId}`) do not inline them:
  the spec offers it only in history.
- `GET /api/dms/{dmId}/messages/{messageId}`: one message of the log
  (tombstones `200`), fresh attachment URLs (§5.8). Unsigned: `401`.
- `GET /api/dms/{dmId}/messages/{messageId}/replies?provider=…`, and
  `GET …/reactions`: as for channels, scoped.

None of the DM read routes admit anonymous readers: an unsigned request
is `401`. That is the spec's own rule, not a choice here: §4.5's list of
routes open to anonymous viewers does not include §7.4's (confirmed by
the OFSCP oracle, 2026-12-07).

## Edits, deletes, reactions (merged spec §7.4 *Write paths*, lost-conn/ofscp#76)

Each write is served on both prefixes, `/api/dms/…` and
`/api/federation/dms/…`, with the same handler and answers:
`PATCH|DELETE …/dms/{dmId}/messages/{messageId}` and
`PUT|DELETE …/dms/{dmId}/messages/{messageId}/reactions/{key}`,
user-signed, local or remote signer. Order of checks, as the merged
§7.4 *Write paths* gives it:

1. Participant: `404` otherwise (as unknown, §7.4).
2. The message, in this conversation's log: `404`; a tombstone is `404`
   for `PATCH` and `PUT` (decision 0017).
3. Author (`403`, edit and delete only), then the edit window (`403`).
4. The body or the reaction key: `400`.
5. A reaction add the actor already holds: `200` with the existing
   `Reaction`, emitting nothing, whatever consent would decide (the same
   way a delivery's duplicate lookup comes before consent).
6. Consent, last: an edit or reaction add towards a local counterparty
   whose `DmGate` would refuse the actor's next DM is `403` `dm_refused`,
   one that would be a request past its limit is `dm_request_pending`.
   A request's sender may edit and react while the request is under its
   limit. A delete and a reaction remove are always allowed. A remote
   counterparty's consent is its own provider's to apply.
7. The change, under the conversation's lock; the consent check runs
   inside the log's lock (`messages::WriteGate`) so it sees the same
   state as the write.
8. When consent let an edit or a new reaction through as an accepted
   conversation's because the actor is inside the counterparty's `allow`
   now (§6.9 rule 3), the counterparty's stored `request` becomes
   `accepted`, as a delivery would make it, with `dm.conversation` to
   them. A `declined` entry is never changed this way.

Edits and deletes are re-sent as `dm.message` with the new position's
cursor; a repeated delete is `204` and emits nothing. A reaction add
(`201`) or remove (`204`) emits `dm.reaction` with `messageId`
(lost-conn/ofscp#63). DM writes never create notifications.

## Real-time (§7.4 *Real-time*)

- **Implicit delivery:** every `dm.message`, `dm.reaction` and `dm.typing`
  for a local user's inbox goes to all of that actor's authenticated
  connections, no subscription needed (`ws::live::HubFanout`, which asks
  `dms` for the pair through the `DmPairs` seam and publishes with
  `publish_to_and_actor`). When that read fails or finds no pair, the
  recipient is the connected local actor that derives the `dmId` with
  the event's author (`ws/dm_recipient.rs`; a SHA-256 per connected local
  actor, under the registry's lock): only a connected recipient can be
  reached anyway, so delivery never depends on the read. A failed read is
  logged. Only the recipient's inbox holds a message,
  so only the recipient is reached this way: a local author learns of
  what they sent through `dm.conversation`, and follows the
  counterparty's provider by subscribing there (§7.4). This holds when
  both participants are local too: a reaction (or edit, or delete) on a
  message goes to the connections of the participant whose inbox holds
  it, plus the conversation's subscribers, and the other participant's
  connections hear it only by subscribing to the `dmId`, as the spec
  has it.
- **`dmId` subscriptions:** `subscribe` with a `dmId` is authorized by the
  participant rule (remote actors over direct-WS too); a non-participant
  gets `not_found`. Subscribers get the conversation's `dm.message` and
  `dm.reaction` events and its `dm.typing` (the MAY, done). A connection
  that both is a local participant's and holds the subscription gets one
  copy.
- **Resume:** `since` on a `dmId` replays the log after the cursor as
  `dm.message`s carrying the message as it stands, edits and deletes at
  their own positions, with decision 0017's truncation rules; a cursor
  issued before a guest upgrade rebuilt the log is truncated too
  (*Guests*, *Cursors*). The hub's
  `Timeline` and `TopicAuthorizer` dispatch on the topic: `dm_…` to
  `dms`, anything else to channels.
- **Typing:** `typing.start|stop` with a `dmId` as `channelId`: a
  non-participant gets `not_found`. A `typing.start` is judged as the
  typist's next DM would be: refused (`error` `dm_refused`) where it
  would be refused, dropped silently where it would be a request, and
  delivered where it would be accepted; towards a remote counterparty it
  is delivered. A `typing.stop` is never answered with a consent error:
  it is delivered where a start would be, and otherwise dropped.
  `dm.typing` goes to the counterparty's connections here and the
  conversation's subscribers (not back to the typist), with the channel
  typing expiry (6 s) and disconnect rules. The stop that an expiry or a
  closed connection sends on the typist's behalf is judged as a start
  would be at that moment: it is dropped once the counterparty has
  declined or blocked the typist since the start, as an explicit stop
  would be.
- Events are delivered under the conversation's lock, in position order.

## Read markers and push

- `GET /api/me/read-markers` (§7.7) lists every listed `DmEntry` as a
  scope (`scopeId` = the `dmId`, no `groupId`) after the channel scopes,
  with exact unread counts from the log's ordinals (the owner's own
  messages excluded), as channels count (`read_markers::scopes`). A
  declined conversation is still listed, so still a scope. `PATCH`
  accepts a marker naming a message of that log, and `read.updated`
  goes to the user's connections as for channels. A `dmId` the user
  does not list (no entry, or one with neither a received message nor a
  pointer), a malformed one, or a message of another log is an unknown
  scope: ignored with `200` (decision 0022).
- Web Push (§10.3): a delivery recorded as an accepted conversation's,
  to a local recipient with no live connection, queues a push through
  the existing sender (`dms::push`), on its direct lane:
  `data.type = "dm"`, `dmId`, `messageId`, tag `dm:<dmId>`, title "New
  direct message from …", the message's preview as body. Never for a
  message request (0030), never to the author. Before each attempt the
  push is checked again (`push::Source`): the recipient still has no
  live connection, the message is still there and not deleted, their
  entry is still `accepted` with its author, and they have not blocked
  the author; otherwise it is not sent, so a decline or block made
  after the message was queued holds.
- At most one push per delivery, within one process: only the write
  that records the delivery in the recipient's entry pushes, whether a
  first delivery's or a retry's repair (`dms::send`), and the dms lock
  that orders those writes is held per process. Across processes a
  first delivery and a repair can both find the delivery unrecorded and
  both push. That is accepted: the cost is a duplicate notification
  (with the same tag, `dm:<dmId>`, which replaces the earlier one where
  the client honours tags), with no effect on data: the entry, the
  pointers and the log are written the same either way.

## For the direct-calls work (§9.7)

`dms::Dms` exposes, as a stable crate-internal API:

- `participant(caller, dm_id) -> Option<Actor>`: the counterparty, by the
  rule above;
- `may_deliver(author, dm_id, to) -> Result<gate::Verdict, DmError>`:
  the `DmGate`'s decision for a delivery from `author` to the local user
  `to` now (`Deliver(consent)`, `Refused` or `Pending`), which §9.7
  *Ringing* and *Who may ring* call for (a ring is refused unless it is
  `Deliver(Accepted)`).

## Guests

Guest claim and merge (§4.8.1, decision 0032) re-key every field that
names the guest, the only time a counterparty may change (§7.4). The
`dmId` is derived from the two actors, so it changes with them:

- `DmPair` rows (`dms::rekey`): each is written anew under the
  re-derived `dmId` and the guest's deleted; one that would pair the
  target with itself is dropped.
- `DmEntry` rows (`dms::rekey`): `owner`, `peer`, `key` and `dm_id`,
  written anew and the guest's deleted. A conversation of the guest with
  its own target is dropped. Where the target already holds an entry for
  the same conversation, the target's is kept (its pointer and preview)
  with the stronger consent state (`declined` over `accepted` over
  `request`, §6.9 *Guest accounts*). When `declined` wins that way, its
  `consent_at` becomes the merge's time, so a contact the target held
  from before the merge does not undo it when the entry is next settled
  (*New rows*, `consent_at`); the same holds for a guest's `declined`
  entry that moves under a merge. A moved entry keeps its record of the
  last message received, at that message's position in the moved log;
  where the target's entry stands, it takes the later of the two.
- The log (`messages::relog`, `dms::relog`), moved before the row naming
  its old `dmId` is deleted, so a crash never loses a log still to
  move. Every row whose `channel_id` is the old `dmId` (`Message`,
  `Reaction`, `UploadUse.scope`) moves, except its `TimelineEvent`s,
  which are dropped (below), with the keys
  built from it (`pos`, `client_key`, `apos`, `foreign_parent`); the old
  tallies go and the new log is numbered afresh. `reply_pos` and `rpos`
  are keyed by message ids, which never change.
  - **Two logs merge** where the target already talked with the same
    counterparty, in the order §7.4 *Cursors across a merge* fixes
    (lost-conn/ofscp#79): a stable two-way merge of the two logs'
    messages, each in its own timeline order, taking the target's next
    message unless the moved log's next one has a strictly earlier
    `createdAt` (ties to the target), given positions `1, 2, 3…` afresh.
    Each message holds one position, standing as it now does: its row
    already holds its edited content or its tombstone, so the edits and
    deletes on the timeline (`TimelineEvent`) are deleted in the move
    and take no positions. The spec requires this of the moved
    messages; the target's events are dropped too, because the new
    generation (below) cuts off every cursor into the target's old
    timeline anyway, so keeping them would replay to no one, and one
    rule for both sides keeps the walk (`relog_walk.rs`) a plain merge
    of messages compared only by `createdAt`. Ordinals and unread
    counts follow: the merged log is numbered afresh from its messages,
    and read markers name message ids. A log moved with no counterpart
    keeps its order, gaps closed (and its events dropped). A moved
    message whose `clientMessageId` its author already used in the
    merged log has it cleared (§4.8.1).
  - **Cursors** (§7.4 *Cursors across a merge*, lost-conn/ofscp#78, a
    MUST). Positions are handed out afresh, so a cursor issued before
    the move no longer marks the same point. Each log row keeps a
    generation (`ChannelLog.generation`, absent and so 0 until the first
    rebuild), and every timeline cursor carries the generation it was
    issued in (`messages::pager::Mark`): `t{seq}` for generation 0, as
    every cursor was before this, and `t{seq}g{gen}` after. A move
    reopens the new log in a generation above both its own and the old
    log's (`log::next_generation`), computed while the log is still
    `merging`, so a resumed move picks the same one. A `since` cursor of
    another generation is one the log cannot place: the `dmId` is listed
    in `truncated` and nothing is replayed, through decision 0017's
    truncation path, and history (and the foreign-reply listing, in the
    same cursor space) answers it `400` as a cursor it did not issue.
    This covers the target's cursors after a merge (even an overlapping
    one where no position moved: the provider does not prove which
    points survive), a cursor of the guest's old `dmId` sent for the new
    one (§7.4 calls it another conversation's; it is always of a lower
    generation), and the same after a claim, which moves each log to its
    re-derived `dmId` with no counterpart and so rebuilds it too. Live
    events carry the generation the write's compare-and-set returned.
    A log never rebuilt (every channel's, and every conversation no
    guest upgrade touched) keeps generation 0, so its cursors, from
    before this change or after, resume as before. Reply and reaction
    cursors are keyed by message ids, which a move does not change, and
    carry no generation.
  - **Fencing.** Both logs leave `open` (`moving`, then `merging`) for
    the move, so no write takes a position in either meanwhile. The old
    log ends `rekeyed` and is never opened again: a write under the old
    `dmId` is refused, or taken back if it raced the fence. Every write
    into a conversation with a local guest is also guarded on the guest
    (decision 0040), so none commits under the old `dmId` once the
    guest's re-keying has begun, and the single registry pass moves
    everything there. (The upgrade's later passes once searched for logs
    left under each old `dmId` of the target's counterparties, by its
    entries and pairs, and moved them again; decision 0040 retired that
    search, `dms::relog::leftovers`, with the passes.) A move run again
    on a `rekeyed` log, as a resumed pass may, merges whatever it finds
    there into the target's log, which rebuilds it once more: it takes a
    new generation again, and cursors issued since the first move are
    truncated too.
  - **Crashes.** Each step is idempotent and the log rows' states say
    which comes next, so a move stopped anywhere is finished by running
    it again (tests: `guest_merge_dm_relog.rs`, stopping at each state
    with `Messages::relog_until`). A step whose compare-and-set finds
    the log already moved on by another process fails as contended
    rather than carrying on from a state it did not read.
  - **Read markers** of the old `dmId` move to the new one; where an
    owner then holds two (the target, or the counterparty), the
    further-forward one in the merged timeline is kept (§4.8.1,
    lost-conn/ofscp#68), and the owner is told with `read.updated`, as for
    a merge's channel markers. Each marker's ordinal and own-message
    count are recomputed in the merged log.
  - **A conversation with oneself** (the guest's with its own target) is
    dropped with its markers, notifications and upload uses, as a deleted
    channel's log is; its log row stays `rekeyed`.

The contact, block and
DM-preference fields are listed in decision 0030 *What names an actor*.
