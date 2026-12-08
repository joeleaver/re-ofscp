# 0029: Direct messages

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §7.4 (DMs: `dmId`, source of truth, sending, conversation
  pointers, listing, single message, real-time, resume, reactions,
  replies, typing, edits and deletes), §8.3 (DM federation transport),
  §7.7 (DM read-marker scopes), §10.3 (DM push), §9.7 (direct calls build
  on this); lost-conn/ofscp#60 (resume, single message), #63
  (`dm.reaction.messageId`)
- **Security requirements:** 1 (identity is `(handle, domain)`), 3
  (outbound rules), 9 (blocking and consent: decision 0028)
- **Replaces:** the "DMs are not built" notes of decisions 0010 and 0024

## Context

The wire types have long been in `ofscp-core` (`wire/dm.rs`, `dm.rs`,
`ws/event.rs`); the provider had no DM routes. This record covers the
whole of §7.4 and §8.3 on this provider. Consent and blocking are decision
0028; every DM delivery passes its `DmGate`.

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
  - `sent_doc`, `sent_at`: the conversation pointer's cached
    `lastMessage` (the canonical `Message` JSON) and when this provider
    stored it, or `""`/`0`;
  - `pointer`: 1 once the owner has a conversation pointer;
  - `consent`: `accepted`, `request` or `declined` (decision 0028);
    `request_count`;
  - `updated_at` (µs): the newer of the last delivery and the last
    pointer write; the listing's order, with `activity` = a sortable
    `"{updated_at:020} {dm_id}"` (`@indexed`) for paging.

A `DmEntry` is listed when it has a received message or a pointer.

## Who is a participant (§7.4 *Non-participants answer as unknown*)

`dms::participants` decides, for a caller and a `dmId`:

1. A `DmPair` for the `dmId` naming the caller: participant, with that
   counterparty.
2. Otherwise, a local user `u` (active, not the caller) with
   `dmId == derive(caller, u)`: participant. Found by deriving over local
   users in batches (one SHA-256 each), the way §7.4 *Sending* describes;
   a hit writes the `DmPair`. A miss is cached in memory for 60 s
   (bounded, 10,000 entries), so a flood of unknown ids costs one scan
   each per minute. Derivation also covers the caller itself as `u`
   (a self-DM is not a conversation: `400` on writes, unknown on reads).
3. Otherwise, a local caller's `DmEntry` under the `dmId` (a pointer to a
   remote actor): participant, with its `peer`.
4. Otherwise: not a participant, answered exactly as an unknown `dmId`
   (`404`, `not_found`, omitted), on every surface the spec lists.

When `to` is given, the check is the spec's: `to` is an active local user
and `dmId == derive(author, to)`; otherwise `400`.

**Guests are never federated** (§4.8; decision 0028 *Guests*): for a
remote caller, a local guest is never resolved as recipient or
participant, neither through `to` nor by derivation. A delivery naming
one is `400` (as an unknown recipient), and reads answer as for an
unknown `dmId`. A guest's pointer `PUT` whose `with` is remote is `403`
`forbidden` ("guest accounts are not federated").

## Sending (§7.4 *Sending*, §8.3)

`POST /api/federation/dms/{dmId}/messages`, user-signed, local or remote
author; the single send path. Order of checks:

1. The body's head (`clientMessageId`, `to`): `400`. A `type` in the body
   is ignored; the stored type is `message`.
2. The recipient: `to` checked, or found by derivation (above); failing,
   `400` (inbox poisoning). The author as recipient: `400`.
3. Consent (`DmGate`, decision 0028): `403` `dm_refused` /
   `dm_request_pending`.
4. Duplicate lookup on `(author, dmId, clientMessageId)`: `200` with the
   existing message.
5. Everything else: the body (`400`), the reply checks (below), the
   attachments (§5.8, through `messages::uploads`, as the media work
   builds it), then the write.

After the write, under the conversation's lock: the recipient's
`DmEntry` records the delivery (and the consent the gate decided); if the
author is local too, the author's `DmEntry` records it as their pointer
(cached `lastMessage`) and the author gets `dm.conversation`. Answer
`201` with the stored `Message`, or `200` for a duplicate, each with its
`clientMessageId`. The provider forwards nothing: §8.3 makes the client
deliver to the recipient's provider, so DMs add **no outbound request
path** (the Web Push of §10.3 uses the existing push sender and its
rules).

Rate limit: deliveries per author, as the other federation ingest routes.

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
federation policy for `with`'s provider: `403` `federation_denied`. Then
the `DmPair` and the caller's `DmEntry` are written (`sent_doc`/`sent_at`
only when `lastMessage` is present; `updated_at` always), consent becomes
`accepted` (writing to someone is consent, 0028), and `dm.conversation`
goes to all of the caller's connections. `200` with the
`DmConversation`. Idempotent.

## Listing and reading

- `GET /api/me/dms`: the caller's listed `DmEntry`s by `activity`,
  newest first, opaque cursors (`d{…}`), §7.2 paging. Each is a
  `DmConversation` with `participants` (the owner and `peer`, sorted),
  `updatedAt`, and `lastMessage` = the newer by *stored* time of the
  received message (read live, so an edit or delete shows) and the cached
  sent message; a tie goes to the received one. The consent state (0028) travels
  in `metadata` as a §5.4 metadata object, `{ "schema":
  "https://{DOMAIN}/schemas/dm-consent", "version": "1.0", "data": {
  "state": "accepted" | "request" | "declined" } }`, until the spec adopts
  consent; §5.4 requires a public JSON Schema, so this PR also serves it
  at `GET /schemas/dm-consent`. Entries whose `peer` does not derive their `dmId`
  with the owner are skipped (§7.4 MUST).
- `GET /api/dms/{dmId}/messages`: the log's history, §7.2 shape and
  cursors, with each message's `reactions` inline (ordered by
  `createdAt`, omitted when empty; §7.4 MAY, done).
- `GET /api/dms/{dmId}/messages/{messageId}`: one message of the log
  (tombstones `200`), fresh attachment URLs (§5.8). Unsigned: `401`.
- `GET /api/dms/{dmId}/messages/{messageId}/replies?provider=…`, and
  `GET …/reactions`: as for channels, scoped.

None of the DM read routes admit anonymous readers: an unsigned request
is `401`. That is the spec's own rule, not a choice here: §4.5's list of
routes open to anonymous viewers does not include §7.4's (confirmed by
the OFSCP oracle, 2026-12-07).

## Edits, deletes, reactions (§7.4, §8.3)

`PATCH|DELETE /api/federation/dms/{dmId}/messages/{messageId}` and
`PUT|DELETE /api/federation/dms/{dmId}/messages/{messageId}/reactions/{key}`,
user-signed, participants only (`404` otherwise). Only the author edits
or deletes (`403`); the §7.1 tombstone and no-op rules apply as decision
0017 has them. Edits and deletes are re-sent as `dm.message` with the new
position's cursor; a repeated delete is `204` and emits nothing. A
reaction add or remove emits `dm.reaction` with `messageId`
(lost-conn/ofscp#63). Consent: an edit or reaction from a sender the
recipient has blocked or declined is `403` `dm_refused` (a delete is
always allowed); a reaction from a requester is `dm_request_pending`.

## Real-time (§7.4 *Real-time*)

- **Implicit delivery:** every `dm.message`, `dm.reaction` and `dm.typing`
  for a local participant goes to all of that actor's authenticated
  connections (`Registry::send_to_actor`), no subscription needed.
- **`dmId` subscriptions:** `subscribe` with a `dmId` is authorized by the
  participant rule (remote actors over direct-WS too); a non-participant
  gets `not_found`. Subscribers get the conversation's `dm.message` and
  `dm.reaction` events and its `dm.typing` (the MAY, done). A connection
  that both is a local participant's and holds the subscription gets one
  copy.
- **Resume:** `since` on a `dmId` replays the log after the cursor as
  `dm.message`s carrying the message as it stands, edits and deletes at
  their own positions, with decision 0017's truncation rules. The hub's
  `Timeline` and `TopicAuthorizer` dispatch on the topic: `dm_…` to
  `dms`, anything else to channels.
- **Typing:** `typing.start|stop` with a `dmId` as `channelId`: a
  non-participant gets `not_found`; a blocked or declined sender gets
  `forbidden`; a requester's typing is dropped silently. `dm.typing` goes
  to both participants' connections here and the subscribers, with the
  channel typing expiry (6 s) and disconnect rules.
- Events are delivered under the conversation's lock, in position order.

## Read markers and push

- `GET /api/me/read-markers` lists every listed `DmEntry` as a scope
  (`scopeId` = the `dmId`, no `groupId`), with exact unread counts from
  the log's ordinals (the owner's own messages excluded); `PATCH` accepts
  a marker naming a message of that log. A `dmId` the user has no entry
  for is an unknown scope (ignored, decision 0022).
- Web Push (§10.3): a delivery to a user with no live connection pushes
  `data.type = "dm"`, `dmId`, `messageId`, tag `dm:<dmId>`; never for a
  message request (0028).

## For the direct-calls work (§9.7)

`dms::Dms` exposes, as a stable crate-internal API:

- `participant(caller, dm_id) -> Option<Actor>`: the counterparty, by the
  rule above;
- `may_deliver(author, dm_id, to) -> Result<Actor, DmRefusal>`: the
  checks of *Sending* steps 2–3 (recipient and `DmGate`), which §9.7
  *Ringing* and *Who may ring* call for.

## Guests

When guest claim/merge (§4.8.1) lands, it re-keys every field that names
the guest, the only time a counterparty may change (§7.4):

- `DmPair.a` and `.b` (and so which pair a `dmId` maps to);
- `DmEntry.owner`, `.peer` and `key`;
- in the shared channel tables, every row whose `channel_id` is the old
  `dmId` (`Message`, `Reaction`, `TimelineEvent`, `ChannelLog`,
  `MessageTally`): `channel_id` itself, and the keys built from it
  (`pos`, `client_key`, `apos`, `reply_pos`, `rpos`, and the log and
  tally keys), since the `dmId` is derived from the two actors and
  changes with them.

Where the target already has a pointer for the same counterparty, the
existing pointer is kept and the guest's dropped. The contact, block and
DM-preference fields are listed in decision 0028 *What names an actor*.
