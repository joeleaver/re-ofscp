# 0030: Contacts, blocking and DM consent

- **Status:** accepted (blocking and consent proposed upstream; see
  *Upstream*)
- **Date:** 2026-12-07
- **Spec:** §6.1 (the `contacts` tier), §6.7 (contacts and their
  federation), §7.3 (extension error codes), §7.4 (DMs), §9.7 (*Who may
  ring*)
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
- A request to a local user who has blocked the caller is `403`
  `contact_refused` (*Blocking*). So is a request whose target is a local
  user who is full: more than `MAX_INCOMING_PENDING` (1,000) incoming
  requests, or more than `MAX_CONTACTS` rows in all. A remote target's
  caps are its own provider's to enforce: counting a remote user's rows
  here would let local users lock each other out of asking them.
- A request to someone the caller has blocked is `409`: no row may exist
  while either side blocks the other, so the caller must unblock first.
- An `accept` across a block is refused the same way: `403`
  `contact_refused` when the requester has blocked the caller, `409` when
  the caller has blocked the requester. (A block deletes the pair's row,
  so this meets only a row a racing request left; see *Blocking*.)
- A caller holds at most `MAX_OUTGOING_PENDING` (200) outgoing requests
  and `MAX_CONTACTS` (5,000) rows in all; past either, a new request is
  `409`. The same caps count a remote asker's rows here.
- Requests (`POST`, `accept`, and the federation route) are rate-limited
  per actor, and the federation route also per remote provider
  (`ratelimit.rs`). Past either, `429` with `Retry-After`.
- `GET` lists the caller's rows oldest first.

### Enforcing the caps

rhypedb has no count aggregate and no multi-row transaction, so a cap
cannot be checked and the row written atomically. Instead a new row is
created first, the counts are taken *with it included*, and if any cap is
exceeded the request takes its own row back and fails. Two racing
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
the accepted row left in place. `Block` rows are never updated, so their
take-back for `MAX_BLOCKS` guards on `key` and `rev` alone.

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

1. A body that does not parse, or a non-canonical actor, is `400`.
2. The signer is not `from`: `403` (§6.7 MUST).
3. `to` is not an active local user: `404`. `from` equal to `to`: `400`.
   This comes before the action is looked at, so an unknown `to` is
   `404` for every action, `remove` included.
4. `request`: as the local `POST` with the roles swapped (`from` asks
   `to`). A new row is `pending` with requester `from`. Blocked by `to`,
   or `to` over its incoming cap: `403` `contact_refused`. Answer
   **`200`** with `to`'s `Contact` (Forumall does the same).
5. `accept`: valid **only** when the row is `pending` with requester
   `to` (requirement 4; the spec's MUST). Otherwise **`404`** and nothing
   changes. Across a block, refused as the local `accept` is. Answer
   **`200`** with `to`'s `Contact`.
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

## Blocking (proposed extension)

A local user may block any actor, local or remote.

- `GET /api/me/blocks` → `{ "blocks": [ { "user", "createdAt" } ],
  "metadata": [] }`, newest first.
- `PUT /api/me/blocks/{userRef}` → **`201`** with the `Block` when new,
  **`200`** when already blocked. Blocking yourself is `400`.
- `DELETE /api/me/blocks/{userRef}` → **`204`**, idempotent.
- At most `MAX_BLOCKS` (10,000) new blocks per user; past that `409`. A
  guest merge carries every block over, even past it (0032, *Caps*):
  the account then makes no new block until it is under the limit, and
  `GET` still lists every block.
- Signed local-account endpoints, as above. Stored as `Block` rows keyed
  `"{owner} {blocked}"` (`@unique`), `owner` and `blocked` `@indexed`.
- `PUT` and `DELETE` define no body and ignore one (§2.5).
- Blocking someone already blocked deletes the pair's contact row again
  (so a request that raced the first block cannot survive it).
  Unblocking restores nothing: a deleted contact stays deleted.

**A block racing a contact request.** The blocker creates the `Block`,
then deletes the pair's row. A request creates its row, then checks for a
block in either direction and, if it finds one, deletes the pair's row
whatever it holds by then (accepted meanwhile too), as the blocker does.
Whichever order the steps interleave in, no row survives both. An
`accept` needs no such second check: the row it accepts was created
either before the blocker's delete, which then removes it (accepted or
not) or leaves the accept nothing to find, or after the block, by a
request whose own check then sees the block and deletes the row,
accepted or not.

When B blocks A:

1. **Contacts:** the pair's row is deleted. If A is remote, B's client
   mirrors `remove` to A's provider, as for any removal. A's contact
   requests to B are refused `403` `contact_refused`.
2. **DMs to B:** every delivery from A to B (messages, edits, reactions,
   typing, decision 0036) is refused `403` `dm_refused`; typing over
   WebSocket gets an `error` `forbidden`, correlated. A may still delete
   messages A already sent (a sender can always retract), and both keep
   reading the conversation's history: a block stops new contact, it does
   not rewrite what was said.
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

**Blocks are never federated.** B's provider holds B's inbox and is the
only place a block can be enforced; telling A's provider would reveal the
block and enforce nothing more.

## DM consent (proposed extension)

Each local user has DM preferences, `GET|PUT /api/me/dm-settings`:

```json
{ "allow": "sharedGroups", "others": "requests" }
```

- `allow` is the tier whose members may DM the user directly:
  `authenticated` (anyone), `sharedGroups` (shares a group hosted here,
  or a contact), `contacts`, or `nobody`. Default **`sharedGroups`**.
- `others` is what happens to a sender outside `allow`: `requests` (the
  message is delivered as a *message request*) or `refuse` (`403`
  `dm_refused`). Default **`requests`**.
- `PUT` replaces both (each required); unknown values are `400`. Stored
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
   `MAX_REQUEST_MESSAGES` (3) messages delivered while the entry is
   `request`; past that, `403` `dm_request_pending`. Reactions from a
   requester are `403` `dm_request_pending`; their typing is dropped
   without an answer (a successful `typing.start` has none anyway, §7.4).

A request is stored, delivered (`dm.message`) and listed like any DM, as
§7.4's MUSTs require. What differs: the listing's `DmConversation` carries
the consent state in its `metadata`, and no Web Push is sent for
it (only the in-app event), so a stranger cannot buzz a phone.

Until the spec adopts consent, the state is not a top-level field: it is
a §5.4 metadata object in the `DmConversation`'s `metadata`,

```json
{ "schema": "https://{DOMAIN}/schemas/dm-consent", "version": "1.0",
  "data": { "state": "request" } }
```

with `state` one of `accepted`, `request` or `declined`. §5.4 requires
the schema to be public, so the provider serves it at
`GET /schemas/dm-consent` (decision 0036 builds that route).

The entry becomes `accepted` when the recipient:

- accepts: `POST /api/me/dms/{dmId}/accept` (**`200`**, the
  `DmConversation`);
- sends the requester a message (on this provider) or records a
  conversation pointer to them (`PUT /api/me/dms/{dmId}`): writing to
  someone is consent;
- becomes their contact, or the sender comes inside `allow`.

`POST /api/me/dms/{dmId}/decline` sets `declined`: later deliveries from
that sender are refused `dm_refused`, the messages already delivered stay
readable, and the conversation stays listed with the consent
metadata's `state` `declined`, so a client may hide it. Any of the acceptances above
reverses a decline. Both routes are local-account endpoints; a `dmId`
the caller has no entry for is `404`.

### The seam: `DmGate`

`privacy::seams` gains:

- `Blocks` (`blocked(owner, actor) -> bool`), implemented by `blocks`;
  `NoBlocks` for bare states.
- `DmPreferencesSource` (`preferences(owner)`), implemented by `blocks`.

`dms::gate::DmGate::check(sender, recipient, entry)` applies the order
above and returns `Deliver { consent }` or a refusal. It is the one place
consent is decided: DM delivery, reactions and typing (0036), and direct
calls (§9.7) all call it.

## Guests

Guest accounts (§4.8) are never federated:

- A local guest's contact request naming a remote user is `403`
  `forbidden` ("guest accounts are not federated").
- A federation request whose `to` is a local guest is `404`, as if the
  guest were not local; a remote party never learns a guest exists.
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
- A guest's block of someone the target already blocks is dropped; the
  target's `DmPreferences` row, if any, wins over the guest's.

## Errors

Extension codes (§7.3: each paired with its nearest registry status):

| Code | Status | When |
| --- | --- | --- |
| `dm_refused` | 403 | blocked, declined, or `others: refuse` |
| `dm_request_pending` | 403 | a requester past the request limit, or reacting |
| `contact_refused` | 403 | a contact request to someone who blocked you or is full |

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
  answering `204`. These land in one spec PR (oracle questions
  Q108–Q111); code comments cite "spec Q108–Q111" where the behaviour
  depends on them, until the PR has a number.
- **Blocking and DM consent** are new public API, so they go to Joe and
  Seth to decide. Meanwhile the three extension codes (`dm_refused`,
  `dm_request_pending`, `contact_refused`, all `403`) are allowed now as
  extension codes (§7.3), and everything else stays this provider's
  extension, behind the seams above. (lost-conn/ofscp#70 has since added
  the three codes to the §7.3 registry, with these statuses; ofscp-core
  and the server now treat them as registered codes.)
- **The consent state** stays out of `DmConversation`'s top level until
  the spec adopts it: it travels as the metadata object above.
