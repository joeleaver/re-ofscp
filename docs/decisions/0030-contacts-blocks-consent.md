# 0030: Contacts, blocking and DM consent

- **Status:** accepted (blocking and consent are now spec §6.8 and §6.9;
  see *Upstream*)
- **Date:** 2026-12-07; revised 2026-12-08 to the final §6.7/§6.8 text
- **Spec:** §6.1 (the `contacts` tier), §6.7 (contacts and their
  federation), §6.8 (blocking), §6.9 (DM consent), §7.3 (error codes),
  §7.4 (DMs), §9.7 (*Who may ring*)
- **Security requirements:** 1 (identity is `(handle, domain)`), 4
  (federated `accept` only answers an outgoing request), 9 (DMs need
  blocking and consent)
- **Replaces:** decision 0009's `NoContacts` seam and its "Contacts are a
  follow-up"

## Context

The `contacts` visibility tier (§6.1) has been backed by `NoContacts`:
nobody was anyone's contact. §6.7 defines contacts and how two providers
mirror them. Spec v0.1 has no blocking and no DM consent, and a provider
that accepts every DM from anyone is an open spam and harassment channel
(security requirement 9). This record designs all three. DMs themselves
are decision 0036; this record defines the gate they pass through.

The code is in `crates/re-ofscp-server/src/contacts/` (contacts and their
federation route), `src/blocks/` (blocks and DM preferences) and
`src/privacy/seams.rs` (the seams other modules consult).

## Contacts (§6.7)

### One row per pair

A `ContactPair` row holds one relationship this provider knows, keyed
`"{lo} {hi}"` by the two canonical actors sorted (`@unique`), with `a`
and `b` (`@indexed`, sorted), `requester` (who sent the request),
`state` (`pending` or `accepted`), `created_at` and `updated_at`.
A row's rhypedb object id names that row for its life, accepted since or
not, so a later row of the same pair has another, with one exception.
rhypedb's id counter only moves forward while the database runs, but on
reopen it is re-seeded past the highest id still present
(rhypedb `schema.md`). An id deleted while it was the highest can
therefore be handed out again after a restart. A late delete by id
could reach a new row of the same pair only if that row was created,
after a restart, while the delete was still in flight. A stronger guard
than the id is a planned follow-up. The deletes a block makes go by it (*Blocking*), so the
schema needs no field of its own for that and no migration.

- When both users are local, the one row *is* both users' entries, so
  the two sides cannot diverge and every change is one compare-and-set on
  one row (decision 0012: rhypedb has no multi-statement transaction).
- When one user is remote, the row is the local user's side only; the
  remote side lives at the remote provider, and the clients keep the two
  in step (§6.7 *Federation*). A row never has two remote actors.
- Each user's view is derived: `user` is the other actor; `direction` is
  `outgoing` when the viewer is `requester`, `incoming` otherwise, and is
  present only while `pending`. `metadata` is `[]`.

### Local endpoints

All are signed local-account endpoints: a remote signer gets `403` before
anything else (security requirement 1). `{userRef}` takes the three §2.2
forms, as on the profile routes.

| Request | Row before | Result |
| --- | --- | --- |
| `POST /api/me/contacts` `{user}` | none | new `pending` row, requester = caller: **`201`** |
| | `pending`, requester = caller | unchanged: **`200`** |
| | `pending`, requester = `user` | **accepted** (*Crossed requests*): **`200`** |
| | `accepted` | unchanged, never downgraded: **`200`** |
| `POST …/{userRef}/accept` | `pending`, requester = `user` | `accepted`: **`200`** |
| | `pending`, requester = caller, `user` remote | `accepted`: **`200`** (a reported acceptance) |
| | anything else | **`404`**, nothing changes |
| `DELETE …/{userRef}` | any | row deleted (cancel, decline or remove): **`204`** |
| | none | **`204`** (idempotent) |
| `GET /api/me/contacts` | | every row of the caller, both directions: **`200`** |

- `user` equal to the caller, or not a canonical actor, is `400`.
- A local `user` (or `{userRef}`) that is not an active local account is
  `404`, as on the profile routes.
- A `user` on a provider the federation policy denies is `403`
  `federation_denied`, after the `400` checks, as for follows. The same
  holds for `accept`: accepting a user whose provider is now denied would
  start a relationship the policy forbids. `DELETE` is never refused, so
  a user can always end a relationship.
- **The *Blocks* step (§6.7 step 6), for a new `POST` only** (the caller
  holds no row for the pair). A request to someone the caller blocks is
  `409` `conflict`: no row may exist while either side blocks the other,
  so the caller must unblock first. Then a request to a local user who
  blocks the caller is `403` `contact_refused`. So is a new request whose
  target is a local user who is full: as many incoming requests as
  `MAX_INCOMING_PENDING` (1,000) allows, or `MAX_CONTACTS` rows in all
  (an incoming request would take a row the total has no room for, so
  the total bounds the incoming limit too). A limit refusal is the same
  answer, body and all, as a block refusal (§6.8 *What the blocked actor
  can observe*). A remote target's blocks and caps are its own
  provider's to enforce: counting a remote user's rows here would let
  local users lock each other out of asking them.
- **A crossed or repeated `POST`, and every `accept`, skip that step.** A
  block deleted the pair's row, so while it lasts every request is new
  and an `accept` finds no row: `404`, exactly as without a block. A row
  they meet in a race is one the blocker deletes (*Blocking*).
- **A reported acceptance** (§6.7 lifecycle step 2 and step 7,
  lost-conn/ofscp#64). When `{userRef}` is a remote user, `…/accept`
  also promotes the caller's own `outgoing` request. The remote user's
  consent lives at their provider, which reported it to the caller's
  client by answering the `request` mirror `accepted` (§6.7 *Delivery*
  item 3); the caller's `accepted` row opens only the caller's own
  `contacts`-tier data. Towards a local user it stays `404`: this
  provider holds both sides, so only the other user's own call accepts
  (requirement 4). The federation route's `accept` always names a user
  hosted here (`to`), so it never takes this path. `decide::Counterparty`
  carries the difference.
- A caller holds at most `MAX_OUTGOING_PENDING` (200) outgoing requests
  and `MAX_CONTACTS` (5,000) rows in all; past either, a new request is
  `409`. The same caps count a remote asker's rows here. Like the
  incoming limit, these apply only to a new request: a crossed or
  repeated one adds no row.
  They are checked before the asked party's block: an asker at their own
  limit gets `409` whether or not they are blocked. Checked after it, a
  `403` at that limit would mean exactly "blocked" (§6.8 *What the
  blocked actor can observe*). Only the asker's own block (`409`) comes
  first, which tells them nothing they don't know.
- Requests (`POST`, `accept`, and the federation route) are rate-limited
  per actor, and the federation route also per remote provider
  (`ratelimit.rs`). Past either, `429` with `Retry-After`.
- `GET` lists the caller's rows oldest first.

### Enforcing the caps

rhypedb has no count aggregate and no multi-row transaction, so a cap
cannot be checked and the row written atomically. The asker's own caps
are checked before the create (so a block stays unobservable, above);
then the new row is created, every count is taken *with it included*,
and if any cap is exceeded the request takes its own row back and fails. Two racing
requests may both take theirs back. Pending counts never settle above
their caps; `MAX_CONTACTS` can be exceeded only by the crossed
acceptance described next.

The take-back deletes the row only while it is still the request this
operation made: guarded on `key`, `rev` (a fresh random id on every write:
the create, and the update to `accepted`), `state == pending` and
`requester` = the asker. So it never touches a later row of the pair, nor
the same row once it changed. If the other party accepted the request in
between (their crossed request, or their `accept`), they were told
`accepted`, so the acceptance stands: the take-back matches nothing, and
the request is answered as the crossed acceptance it became (**`200`**
with the accepted row), not `409` or `403`. Letting it stand keeps the
row that pushed a count over its cap. So when the cap was `MAX_CONTACTS`,
either party may settle one row over it for each acceptance that lands
inside that window. We accept that small overshoot: undoing a contact the
other side was already told is accepted would make the two providers
disagree. If the other party removed the row instead (a decline), the
take-back matches nothing, and the request fails with its original
refusal. Only when
the count itself failed (a database error) is the request still `500`,
the accepted row left in place. Blocks have no take-back: their limit is
kept on a count reserved before the block is written (decision 0038).

### Crossed requests

A request that meets the other party's own outstanding request to the
caller is an acceptance: both have asked, so both have consented. The
same rule holds on the federation route. Without it, two users who ask
each other at the same time end with two outgoing requests at two
providers and no way to accept either (each accept is valid only against
an outgoing request, §6.7). It does not weaken requirement 4: the row
becomes `accepted` only when the receiving provider already holds a
request *from its own user* to the other.

### Federation route

`POST /api/federation/contacts` `{action, from, to}`, user-signed:

In §6.7's order of checks:

1. A body that does not parse, or a non-canonical actor, is `400`.
2. The signer is not `from`: `403` (§6.7 MUST).
3. `from` equal to `to`: `400`. Then `to` is not an active local user:
   `404`. This comes before the action is looked at, so an unknown `to`
   is `404` for every action, `remove` included. A `remove` naming a
   local handle is applied first, deleting the row whatever the
   account's state, and then answered with the same `404`: a disabled
   account's row would otherwise come back when it is re-enabled. A
   local guest is the exception (*Guests*): to a remote `from` it is no
   user here at all, so a `remove` naming one deletes nothing.
4. `request`: as the local `POST` with the roles swapped (`from` asks
   `to`). A new row is `pending` with requester `from`. A new request
   blocked by `to`, or with `to` at its incoming limit: `403`
   `contact_refused` (crossed and repeated requests skip this). Answer
   **`201`** with `to`'s `Contact` when it records a new row, **`200`**
   when crossed or repeated.
5. `accept`: valid **only** when the row is `pending` with requester
   `to` (requirement 4; the spec's MUST). Otherwise **`404`** and nothing
   changes. It skips the *Blocks* step: across a block there is no row,
   so it is `404`. Answer **`200`** with `to`'s `Contact`.
6. `remove`: delete the row; **`204`** whether or not there was one (an
   unknown `to` is still `404`, by step 3).

`from` may be local: the row model makes the route do exactly what the
local endpoint does, so a client may use either. The provider never sends
contact requests itself: §6.7 makes the client mirror its changes, so
this work adds **no outbound request path**.

### The `contacts` tier

`Contacts::are_contacts(a, b)` reads the pair's row: true only when it is
`accepted`. A remote viewer passes a local subject's `contacts` tier
once the local side is accepted, which §6.7 reaches only after the
reverse `accept`.

## Blocking (§6.8)

A local user may block any actor, local or remote. Discovery advertises
`capabilities.blocking: true` (§3.1). The bodies are ofscp-core's
`Block` and `BlocksResponse`, each with `"metadata": []`.

- `GET /api/me/blocks` → `{ "blocks": [ { "user", "createdAt",
  "metadata": [] } ], "metadata": [] }`, newest first.
- `PUT /api/me/blocks/{userRef}`, in §6.8's order: a malformed
  `{userRef}`, or the caller in any form, `400`; a local `{userRef}`
  naming no active user here, `404` (a remote actor is not looked up);
  already blocked, **`200`** with the existing `Block`; a new block past
  `MAX_BLOCKS` (10,000) per user, `409` `conflict`; otherwise **`201`**
  with the new `Block`. The limit is kept on a per-account count
  (`BlockCount`) that a new block reserves its place in before its row
  is written, so a refused block never stands (decision 0038).
- `DELETE /api/me/blocks/{userRef}` → **`204`**, idempotent, never
  refused for an unknown or disabled actor.
- A guest merge carries every block over, even past `MAX_BLOCKS` (0032,
  *Caps*): the account then makes no new block until it is under the
  limit, and `GET` still lists every block.
- Signed local-account endpoints, as above. Stored as `Block` rows keyed
  `"{owner} {blocked}"` (`@unique`), `owner` and `blocked` `@indexed`.
- `PUT` and `DELETE` define no body and ignore one (§2.5).
- Blocking someone already blocked deletes the pair's contact row again
  (so a request that raced the first block cannot survive it).
  Unblocking restores nothing: a deleted contact stays deleted.

**A block racing a contact request.** The blocker creates the `Block`,
then deletes the pair's row. A request creates its row, then checks for a
block in either direction and, if it finds one, deletes its own row
whatever it holds by then (accepted meanwhile too), as the blocker does.
Whichever order the steps interleave in, no row survives both.

Both deletes name one row, by its object id, guarded on the pair's key
(`PairStore::delete_instance`), never the pair as such. So a delete that
lands late, after the blocker unblocked and someone asked again, leaves
that newer row alone: it is not the row the block stood beside. The
blocker reads the pair's row after writing (or meeting) its block, then
reads its block again, and deletes the row only if that is still the same
block (its `rev`; an unblock and a new block make another). The block
then stood all the while, so the row read stood beside it. If the block
is gone, the blocker deletes nothing, since a row read after an unblock
may be one a request made since. That is decided at the second read: if the
owner unblocks after it, while their own block request is still in
flight, the delete still goes ahead and removes the row read, even if it
was accepted in between. The owner raced their own unblock against their
own block, so the block's effect wins. The old delete by pair did the
same. A request's delete needs no second
read: the row it made existed when its check saw the block. Neither
delete can remove a row of the pair created after an unblock; the
interleavings are forced in `tests/blocks_races.rs`. An
`accept`, and a crossed or repeated request, skip the *Blocks* step and
need no second check, since none creates a row: the row they meet was
created either before the blocker's delete, which then removes it
(accepted or not) or leaves them nothing to find, or after the block, by
a request whose own check then sees the block and deletes the row,
accepted or not. Should the blocker's delete itself fail, the `PUT`
fails and the repeated `PUT` deletes the row (§6.8 item 1).

When B blocks A:

1. **Contacts:** the pair's row is deleted. If A is remote, B's client
   mirrors `remove` to A's provider, as for any removal. A's new contact
   requests to B are refused `403` `contact_refused`, and B's own new
   request naming A `409`; an accept from either side finds no row and
   is `404`.
2. **DMs to B:** every delivery from A to B (messages, edits, reactions,
   typing, decision 0036) is refused `403` `dm_refused`; typing over
   WebSocket gets an `error` `dm_refused`, correlated (§6.8 item 2). A
   may still delete messages A already sent (a sender can always
   retract), and both keep reading the conversation's history: a block
   stops new contact, it does not rewrite what was said.
3. **Direct calls:** A may not ring B (§9.7 *Who may ring*: whoever may
   not DM B may not call B). The calls work asks `DmGate` (below).
4. **Privacy:** A is treated as if in B's `denyList` (§6.1 step 2), so A
   sees B's profile without extras, B's presence as `offline`, and none
   of B's memberships.
5. **Notifications:** nothing A writes makes a feed entry, or a push,
   for B: all entry kinds (mentions, replies and `all`-mode message
   entries) are dropped, after the read-access check.
6. **Not affected:** channel messages in groups both belong to (hiding
   them is the client's business), and anything B sends to A.

**What a blocked sender sees:** the same `403` `dm_refused` a recipient's
`refuse` setting gives (below), so a block is indistinguishable from a
refusal. Silently accepting and dropping was rejected: A reads B's
provider for its own sent messages (§7.4 *Reading a whole conversation*),
so a "delivered" message that is not there is a contradiction, not
discretion.

**What `capabilities.blocking: true` depends on.** §6.8 makes a provider
that advertises blocking enforce all of *What a block does*, so the
capability stays `true` only if each of these lands with its block check,
in the change that adds the surface:

- **DMs** (decision 0036): `403` `dm_refused` on a new DM from A to B, on
  A's edits of the messages A sent B, and on A's reaction adds in the
  conversation; a `typing.start` from A not delivered and answered with
  an `error` `dm_refused`.
- **Direct-call rings** (§9.7, decision 0028): a `call.join` by A that
  would ring B refused with an `error` `dm_refused`.
- **Guest claim and merge** (§4.8.1): blocks re-keyed to the new actor,
  and every contact row of a pair left blocking (in either direction)
  deleted, whatever the contact rules below would keep.

A change that adds one of these surfaces without its check must turn
`blocking` off in `discovery::document` until the check lands.

**Blocks are never federated.** B's provider holds B's inbox and is the
only place a block can be enforced; telling A's provider would reveal the
block and enforce nothing more.

## DM consent (§6.9)

Each local user has DM settings, `GET|PUT /api/me/dm-settings`, carried
as ofscp-core's `DmSettings` and `DmSettingsUpdate`:

```json
{ "allow": "sharedGroups", "others": "requests", "metadata": [] }
```

DM consent is served, with the DMs of decision 0036: discovery
advertises `capabilities.dmConsent`, and the settings routes are always
mounted. (Until DMs gated on it, a switch kept both off, since
advertising consent the server did not enforce would have claimed a
guarantee it did not keep; the switch went with the DM work.)

- `allow` is the tier whose members may DM the user directly:
  `authenticated` (anyone), `sharedGroups` (shares a group hosted here,
  or a contact), `contacts`, or `nobody`. Default **`sharedGroups`**.
- `others` is what happens to a sender outside `allow`: `requests` (the
  message is delivered as a *message request*) or `refuse` (`403`
  `dm_refused`). Default **`requests`**.
- `PUT` replaces both (each required); unknown values, a body that is
  not an object, and a `metadata` that is not a metadata list are `400`.
  The request's `metadata` is not kept; the answer's is `[]`. Stored
  as a `DmPreferences` row per user (`blocks::DmSettings`, behind the
  `DmPreferencesSource` seam); a user with no row has the defaults.

Defaults never refuse a well-formed DM, so a client that knows nothing of
this extension interoperates: the first message from a stranger arrives,
only marked as a request.

### Message requests

The recipient's conversation entry (decision 0036, `DmEntry`) holds a
`consent` state: `accepted`, `request` or `declined`. It is decided at
each delivery, in this order:

1. Blocked by the recipient: refuse `dm_refused`.
2. The entry is `declined`: refuse `dm_refused`.
3. The entry is `accepted`, or the sender is inside `allow` now: deliver
   as normal, and the entry becomes (or stays) `accepted`.
4. `others` is `refuse`: refuse `dm_refused`.
5. Otherwise it is a request. A sender may have at most
   `MAX_REQUEST_MESSAGES` (3) messages in the conversation while the
   entry is `request`; past that, `403` `dm_request_pending`. Edits and
   reaction adds are judged by the same verdict (merged spec §7.4
   *Write paths*, lost-conn/ofscp#76, decision 0036): allowed under the
   limit, `dm_request_pending` past it, `dm_refused` where a delivery
   would be refused. A requester's `typing.start` is dropped without an
   answer (a successful `typing.start` has none anyway, §7.4).

The limit counts the sender's messages in the conversation's log (its
`MessageTally`), so a delivery whose entry write failed still counts.
It is not reset, so a conversation that goes back to `request` never
does (only `accepted` and `declined` are set by hand).

A request is stored, delivered (`dm.message`) and listed like any DM, as
§7.4's MUSTs require. What differs: the `DmConversation`'s top-level
`consent` field (§6.9) says `request`, and no Web Push is sent for it
(only the in-app event), so a stranger cannot buzz a phone. When a
delivery creates the recipient's entry or changes its consent,
`dm.conversation` goes to the recipient before the `dm.message`.

The entry becomes `accepted` when the recipient:

- accepts: `POST /api/me/dms/{dmId}/accept` (**`200`**, the
  `DmConversation`);
- sends the requester a message (on this provider) or records a
  conversation pointer to them (`PUT /api/me/dms/{dmId}`): writing to
  someone is consent;
- becomes their contact: whenever a pair's row becomes `accepted` (a
  local accept, a crossed request, a federated `accept`, or a local
  accept recording a remote acceptance: all of them
  `ContactBook::apply`'s one acceptance step), each local party's
  existing entry for the other becomes `accepted`, with the entries'
  compare-and-set under the conversation's lock, and `dm.conversation`
  goes to that party when a listed entry changed
  (`contacts::BecameContacts`, implemented in `dms/contacts.rs`). This
  matters under `allow: nobody`, which keeps a contact out (rule 3 does
  not count contacts there), and for the stored state the listing
  shows. A pair that is accepted already (a repeated request) changes
  nothing, so a decline made after becoming contacts stands. If the
  entry's write fails, it is logged and the contact still stands. A
  guest merge that moves an accepted contact to the target is not a new
  acceptance: the guest's entry became `accepted` when the guest became
  the contact, and merging the entries keeps the stronger state (§6.9
  *Guest accounts*). See *Contacts settle a DM's consent* below for the
  case where that write was lost;
- or the sender comes inside `allow` (at their next delivery, rule 3).

`POST /api/me/dms/{dmId}/decline` sets `declined`: later deliveries from
that sender are refused `dm_refused`, the messages already delivered stay
readable, and the conversation stays listed with `consent: "declined"`,
so a client may hide it. Any of the acceptances above but a sender's
coming inside `allow` reverses a decline. Both routes are
local-account endpoints, define no body (one sent is ignored), and
answer `200` with the `DmConversation`, sending `dm.conversation` to
the caller's connections when the state changed; a `dmId` not in the
caller's list (no entry, or one with neither a received message nor a
pointer) is `404`.

### Contacts settle a DM's consent

The acceptance step above writes the entries after the contact row, so
a failed or raced entry write would leave a contact whose DMs are still
requests. Every read of an entry for the gate or the listing therefore
settles it first (`dms::contacts::settle_contact`), through the
`Contacts::accepted_at(a, b)` seam (when the pair's row became
`accepted`, unix seconds, from its `updated_at`):

- a `request` entry of an accepted pair becomes `accepted`;
- a `declined` entry becomes `accepted` only if the contact was
  accepted after the decline: each entry keeps `consent_at` (µs), when
  its consent last changed. Contacts are timed in whole seconds, so a
  decline in the same second as the acceptance stands (the conservative
  reading: a decline is never overridden by doubt).

Settling writes the entry back (compare-and-set) and sends
`dm.conversation` as the acceptance step would.

### The seam: `DmGate`

`privacy::seams` gains:

- `Blocks` (`blocked(owner, actor) -> bool`), implemented by `blocks`;
  `NoBlocks` for bare states.
- `DmPreferencesSource` (`preferences(owner)`), implemented by `blocks`.

`dms::gate::DmGate::decide(recipient, sender, entry, delivered)`
(`delivered`: the sender's message count, for the limit) applies the order
above and returns `Verdict::Deliver(consent)`, `Refused` or `Pending`. It is the one place
consent is decided: DM delivery, reactions and typing (0036), and direct
calls (§9.7) all call it.

## Guests

Guest accounts (§4.8) are never federated:

- A local guest's contact request naming a remote user is `403`
  `forbidden` ("guest accounts are not federated").
- A federation event whose `to` is a local guest is `404`, as if the
  guest were not local, for every action: a `request` records nothing, an
  `accept` accepts nothing, and a `remove` deletes nothing (unlike a
  disabled account's, which is applied first). The answer is the one an
  unknown handle gets, so a remote party never learns a guest exists.
- Between local users, guests ask, accept, remove and block like anyone.

The account decides who is a guest (`AccountStore::is_local_guest`, or
the `is_guest` flag of the user row already read): a remote actor is never
one here, whatever its handle.

## What names an actor

Every stored field that names an actor holds its canonical
`handle@domain` (security requirement 1):

| Type | Fields |
| --- | --- |
| `ContactPair` | `key` (`"{lo} {hi}"`), `a`, `b`, `requester` |
| `Block` | `key` (`"{owner} {blocked}"`), `owner`, `blocked` |
| `DmPreferences` | `owner` |

Guest claim or merge (§4.8), which re-keys an account, must rewrite all
of them. Where the rewrite clashes:

- A merged guest's contact row yields to the target's existing row for
  the same other party (the target's is kept, the guest's deleted).
- A row that would pair the target with itself is dropped.
- Where a user is left holding two blocks of the same actor, the older
  `createdAt` is kept; a block that would make a user block themselves
  is dropped (§6.8 *Guest accounts*). The target's `DmPreferences` row,
  if any, wins over the guest's.
- Blocks win over contacts: when the re-keyed blocks leave a pair where
  either blocks the other, every contact row of that pair is deleted,
  whichever row the rules above would keep (§6.8 *Guest accounts*). No
  row may stand while a block does.

## Errors

The spec registers all three as standard codes (§7.3 registry), and so
do ofscp-core's `ErrorCode` registry and this provider's
`problem::REGISTRY`.

| Code | Status | When |
| --- | --- | --- |
| `dm_refused` | 403 | blocked, declined, or `others: refuse` |
| `dm_request_pending` | 403 | a requester past the request limit, or reacting |
| `contact_refused` | 403 | a new contact request to someone who blocked you or is full |

Each has a description at `/problems/{code}` like the registry codes
(decision 0002).

## Upstream

Proposed to the OFSCP oracle on 2026-12-07, which answered the same day:

- **§6.7, accepted for the spec.** Crossed requests; no downgrade on a
  repeated request (`200` unchanged, `201` new); the federation route's
  answers (`request` and `accept` `200` with `to`'s `Contact`; `remove`
  `204` even when nothing existed; `404` when `to` is not local; `400`
  for `from` equal to `to` or a bad body; `403` when the signer is not
  `from`; `404` for an `accept` without an outgoing pending request;
  `federation_denied` per §8; a local `from` applied as the local
  endpoint would); and `DELETE /api/me/contacts/{userRef}` with no entry
  answering `204`. These landed in lost-conn/ofscp#64 (oracle
  questions Q108–Q111), with the reported acceptance (lifecycle step 2);
  older code comments cite "spec Q108–Q111" for them.
- **Blocking and DM consent** were new public API, so they went to Joe
  and Seth. They are now spec §6.8 and §6.9 (lost-conn/ofscp#70),
  with the three codes registered; ofscp-core and the server treat them
  as registered codes. This record was revised on
  2026-12-08 to match the final text: the `409` for the caller's own
  request across a block, the `404` for an accept across one, the limits
  applying only to new requests, the federation route's `201`, and the
  `blocking` capability.
- **The consent state** is `DmConversation`'s top-level `consent`, as
  §6.9 defines it; the metadata object this record once proposed for it
  was never served.
