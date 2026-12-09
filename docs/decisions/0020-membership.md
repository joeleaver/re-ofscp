# 0020: Group membership

- **Status:** accepted. The spec-gap defaults below were confirmed by the
  OFSCP oracle on 2026-11-27 and are in the spec as lost-conn/ofscp#35;
  stale join requests are lost-conn/ofscp#39;
  the join body and the request listing are lost-conn/ofscp#44.
- **Date:** 2026-11-27
- **Spec:** §5.7 (join, leave, members, role changes, kicks, nicknames,
  `member.updated`, join requests), §5.5 (`Group.membership`), §7.2
  (paging), §8.2 (remote members, the channel join alias), §11 (private
  tiers); schemas `member.json`, `join-request.json`,
  `join-create-request.json`, `join-requests-page.json`, `group.json`,
  `ws/member-updated.json`
- **Security requirements:** 1 (identity is `(handle, domain)`),
  5 (access re-checked on every membership change), 6 (private groups are
  invite-only), 7 (no event to someone who cannot read the channel)
- **Builds on:** 0014 (groups, the owner as `Group.owner`, pending rows,
  revision claims), 0010 (live re-checks, the commit→hold window)

## Context

Decision 0014 left membership minimal: seams to add, re-role and remove a
`Membership` row. §5.7 adds the HTTP surface. It also leaves gaps: where
the owner sits in a member list, who may read the list, repeated joins,
and how ownership changes hands. rhypedb has no multi-object
transactions and no `ORDER BY`.

## Decisions

### Defaults for the spec's gaps

1. **The owner is a member.** The list shows the owner as
   `{user, role: "owner", joinedAt}`. The order is provider-defined but
   stable for paging. Here it is `(joinedAt, user)`, backward (newest
   first) by default. **An ownership transfer changes no one's
   `joinedAt`** (lost-conn/ofscp#35): the creator's is the group's
   `createdAt`, the new owner keeps the one their membership had
   (`Group.owner_joined_at`), and the former owner's new row is written
   with the one they held as owner.
2. **Who sees the list.** We use §5.7's MAY: a `public` or
   `discoverable` group's list is open to signed non-members, local or
   remote (remote signers pass the federation policy like any signed
   route). Any other group's list is for members: a non-member gets
   `403` (`members_only`). Unsigned is `401` whatever the tier: §5.7 says
   the route is not an anonymous-reader route.
   - **Members see every member.** We don't use the MAY to leave hidden
     members out of a group's own member list.
   - **A non-member sees the owner, and each member whose membership
     visibility (§6.1, §6.6) admits them.** The owner is always listed:
     the group's `owner` field names them anyway (§5.5). A local member is
     judged by their own `membershipVisibility`, allow and deny lists, as
     for `GET /api/users/{handle}/memberships` (decision 0009).
   - **Remote members are omitted for every non-member viewer.** Their
     `membershipVisibility` lives on their home provider and is not
     federated, so we cannot determine it. §5.7 (as clarified by
     lost-conn/ofscp#67, spec `7aeceec`) lets a provider omit members whose
     setting it cannot determine, if it decides consistently per viewer:
     all of them or none. We omit all of them, for every non-member, so
     paging stays stable and `member.updated` matches the listing.
   - **Best effort.** A member's authorship in channels a non-member can
     read still shows that they take part; hiding a membership keeps them
     out of the list and the member events, not out of the history.
   - **Paging stays stable.** Hidden members are skipped, not counted: a
     non-member's page holds up to `limit` shown members, `nextCursor` is
     present only when another shown member follows, and `prevCursor`
     only when one lies before (`groups/roster_view.rs`). Cursors are the
     same positions members get, so a cursor stays valid when a member
     hides or shows themselves between pages; the walk then simply
     includes or skips them.
   - The route and `member.updated` (default 8) share one decision,
     `Groups::member_listing` (`Everyone`, `Shown` or `Refused`), and one
     privacy judge, `MembershipPrivacy`.
3. **Repeated joins.**
   - A join to a `request` group that already has a pending request from
     the caller answers `202` with that request.
   - After a deny, the next join makes a new request.
   - Approving someone who is already a member answers `200` with their
     `Member`.
4. **Leaving.** A caller who is not a member gets `404`, and the owner
   gets `409` (§5.7).
5. **Approve and deny** are not bound by the subset rule. The approved
   role is always `member`.
6. **Stale join requests** (lost-conn/ofscp#39; confirmed by Joe via the
   oracle 2026-11-27). A change of tier or `joinPolicy` keeps pending
   requests. While the effective join policy is `invite` (the policy, or
   a tier such as `private` that makes the group invite-only), approve
   answers `409` ("the group no longer takes join requests") and leaves
   the request pending. That check comes before the already-a-member
   `200`. What admits a join (the policy for an open join or an approval,
   the invite for a redemption) is judged again once its row is written but
   still pending, and once more when it is active, before its pending
   request is dropped (`groups/admission.rs`). If a switch to invite-only
   landed after the first check, the new member is taken back and the
   answer is `409`, the request kept. A process that dies between the
   activation and that last check leaves the member in, admitted by what
   the check before the activation saw; with no mark on the row for the
   sweeper to tell such a join from a settled one, nothing takes it back.
   Their pending request is then left too. A member can be removed and a
   request denied as usual. Deny works under any policy; under
   `open` (or `request` again) approve admits as usual.
7. **A member has no pending request.** Becoming a member by any path
   (`add_member`: an open join, an approval, an invitation) deletes the
   actor's pending request, and a request written just as its asker
   became a member is taken back (the join answers `200`). So in practice
   approve never meets an already-member; the `200` case stays for the
   race.
8. **`member.updated`** is sent only when a role or `displayNameOverride`
   changes, never for joins, leaves or no-op writes. Both parties of a
   transfer get one. On the group's channels it goes to subscribers who
   read the channel and to whom we would list the member (default 2,
   lost-conn/ofscp#46): every member, and a non-member reading a
   `public` or `discoverable` group's channel only when the member is the
   owner or a local member whose membership visibility admits that
   non-member; never about a remote member (default 2,
   lost-conn/ofscp#67). The
   member's own connections always get it. Privacy is judged per event,
   when it is sent: a member who hides their memberships later is not
   retracted from what was already sent, as the list a viewer already
   fetched is not.

### The surface

- Every route needs a user signature. Unsigned is `401`, and so is a
  provider signature (0021). Remote signers act exactly as local ones.
- A `{userRef}` resolves to a full actor (`profiles::user_ref::resolve_actor`):
  - a bare handle is a local user;
  - an actor or user URI names anyone, local or remote.

  So `alice` and `alice@providerb.example` are different members. A
  malformed reference is `404`.
- The channel alias `POST .../channels/{c}/join` (§8.2) answers exactly as
  the group join, whatever `c` names.
- Authorization comes before body validation (0014). The routes parse a
  body but hand its error to the operation, which answers it (`400`) only
  once the caller is authorized; a caller lacking permission gets
  `403`/`404` whatever it sends. A join is the exception (next point).
  For a role change the checks run in §5.7's order (lost-conn/ofscp#51):
  1. `manage`, then the body's shape (`400`);
  2. `owner` routes to a transfer (owner only, else `403`);
  3. acting on the owner is `403`, for the owner too;
  4. the target exists (`404`);
  5. the subset rule on the current role;
  6. the role exists (canonical or catalogued), else `400`;
  7. the subset rule on the requested role.
- **A join's body** (`{message?}`, `ofscp_core::wire::JoinCreate`;
  lost-conn/ofscp#44, `groups/join_body.rs`) is optional (*Optional request
  bodies*, below). The checks run in this order:
  1. the group exists (`404`), before every other answer, the next check's
     included (§5.7, lost-conn/ofscp#50);
  2. a non-empty body is JSON, else `400`, whoever the caller is and
     whatever the policy. Only the syntax is checked: white space alone
     is not JSON, while depth and number range do not matter;
  3. a member gets `200`, an invite-only group answers `403`, and an
     `open` group admits. All three ignore the body;
  4. under `request`, the body matches the schema and the message is
     within our limit, else `400`. A repeat is checked too. A JSON string
     with a lone surrogate (`"\ud800"`) cannot be represented, so a
     `message` or an unknown field's name holding one is `400` here, though
     its syntax passes check 2;
  5. the pending request, if there is one, is the answer.
- **The subset rule** is `access::may_act_on`. A role's permission set is
  the actions in the group's effective permission map that list it. The
  owner holds every action, and an unknown role holds none. The caller
  must hold a superset of the target's set.
- **Nicknames** are trimmed, at most 64 characters, and blank clears
  them. The owner's row, if any, is dormant, so the owner's nickname is
  `Group.owner_display_name`. Writing it (N) moves the group's revision,
  one compare-and-set on the revision and the owner, taking no claim,
  though `updatedAt` stays, since no field of the group itself changed.
  If the owner hands the group on before the write lands, it misses and
  the nickname goes to the row the transfer writes for them.
- **Join messages** are at most 500 characters (provider policy, which
  §5.7 allows; `400` over it) and are kept exactly as sent, blank ones
  included. A body over the 16 KiB request limit is `413` (§2.5).
- **Limits.**
  - A group holds at most 10,000 members (`MAX_MEMBERS_PER_GROUP`).
  - An actor holds at most 1,000 memberships (`MAX_MEMBERSHIPS_PER_ACTOR`;
    `GET /api/me/groups` lists them all).
  - A group has at most 1,000 pending requests.

  Each limit is checked before the write and counted again after it. A
  write found over a limit takes itself back (`403`). A row left for a
  group's owner by a transfer is not a membership: it counts neither
  toward the group's members nor toward the actor's memberships.
- **A transfer** gives the new owner an owned group and the former owner
  a membership, so it checks `MAX_GROUPS_PER_OWNER` for the one and
  `MAX_MEMBERSHIPS_PER_ACTOR` for the other at T2, before it writes
  anything (`403`). It cannot take itself back after committing; a group create or
  a join by the same actor racing it recounts after its own write and
  backs out instead, so a create or join can overshoot only if its
  recount ran before the commit, by one; so can transfers checked at the
  same time (0014). This small window is accepted as is
  (`groups/transfer.rs`, `check_transfer_limits`): closing it would need a
  multi-object transaction.
- `GET /api/groups/{g}` adds the caller's own `membership` and is sent
  `Cache-Control: private, no-cache`, since the body differs per caller.

### Optional request bodies

Four OFSCP bodies are optional: a join's, a reaction `PUT`'s (0017), a group
pointer `PUT`'s (0018), and the one shared by notification `seen` and `read`
(0023). An invite create's is required (0019). Each optional one reads its body through
`optional_body::present`:

- Only a zero-length body counts as absent, whether it was left out, sent
  with `Content-Length: 0`, or streamed without a byte.
- Anything else must be JSON. White space alone is not, so it is `400`.

Each route judges a body at the point in its own order of checks that its
decision gives (a reaction's, for one, after visibility, `react` and the
message).

This is the spec's own rule since lost-conn/ofscp#50 (merged as c9d75e6; §2.5,
*Optional request bodies*).

Every body, optional or not, that decodes to a struct must be a JSON object:
serde alone would read one from an array, field by field. The server reads
such bodies as `object_body::Object` or checks the parsed value;
`ofscp_core`'s `JoinCreate`, `InviteCreateRequest` and
`NotificationsMarkRequest` refuse it themselves.
Push subscribe's nested `keys` is read as an `Object` too. (Other nested
objects are not yet: a message's `content` and `reference`, metadata entries,
and the keys in a remote key document.)

The whole body must be JSON text, and so UTF-8, members the route ignores
included. `serde_json::from_slice` does not check the encoding of what it
skips, so `Object` reads the whole text as a `RawValue`, which does, before
decoding it; `JoinBody` checks for itself, and a parse into `Value` builds
every string. Remote key documents are read as an `Object` as well.

Where a member is ignored, its value need only be grammatical: RFC 8259 allows
`1e999` and an escaped lone surrogate (`"\ud800"`), so on a reaction `PUT` an
unknown member holding one is ignored, not `400`. (A member *name* holding a
lone surrogate is still `400`: it cannot be represented here.) The value of
`unicode` or `image` must of course be a string that can be represented.

A reaction `PUT` that repeats a member takes the last one, as it did before it
was read as an `Object`: RFC 8259 leaves a repeat's meaning open, the spec and
the schema do not forbid one, and WebSocket `reaction.add` takes the last too.

### Paging

rhypedb cannot order, so the member and request lists are read whole and
sorted in memory. The group limits above keep that bounded.

- A cursor is opaque base64url of `"{list scope}\n{at}\n{id}"`. A cursor
  from another list or group is `400`.
- `limit` is lenient (§7.2): it defaults to 50, is clamped to 100, and a
  bad value falls back to the default.
- `nextCursor` is present only when more items follow.
- `prevCursor` marks the first item, and is sent only when items lie
  before it.
- The request list has the same `{items, page}` shape, ordered by
  `(requestedAt, id)`.
- A cursor is a position, so it stays valid once the item it was issued at
  is gone (§5.6, §5.7, lost-conn/ofscp#44).
- The request and invite lists are read without a `.limit`. A race or a
  crash can leave a few rows past the group's limit, and a cut made before
  sorting would hide arbitrary ones from every page.

### Join requests

- `JoinRequest` rows exist only while their request is pending. Approve
  and deny delete them, and a group purge deletes them too.
- `key` (`@unique`, `"{group} {actor}"`) holds at most one pending request
  per actor.
- A request written while the group was being deleted is taken back.

### Ownership transfer

The owner is `Group.owner`. Every other membership is a `Membership` row,
and every write of a row is a compare-and-set on its status and its whole
**version**, setting a fresh one. An owner's own row, if any, is
*dormant*: kept, and ignored by every reader while they own the group.

**Row versions** (`groups/row_write.rs`, `groups/legacy_transfer.rs`).
The version is `Membership.transfer_id`; `schema.rhype` is unchanged.

| value | written by | read as |
|---|---|---|
| null | the old release | unversioned: *stamped* (given a marked version) before any other write |
| `xfr_…` | the old release | a version, marked |
| `u:…` | this release | a version, unmarked |
| `m:…` | this release | a version, marked: a transfer to or from this member may be prepared |
| anything else | nobody | a version, marked (it costs at most a fence) |

A fresh version is built at each send from the time, a process counter
and 128 random bits, so it is never reused nor derived from a read. Only
group deletion's `ended` keeps a version, and it is terminal.

**One writer each.** Nothing outside `groups/row_write.rs` writes a
`Membership` row, except group deletion ending its rows and the purge;
nothing outside `groups/owner_store.rs` writes a group's `owner`, except
creating the group. `tests/write_owners.rs` greps for both. A guest
upgrade's re-keying (decision 0032) goes through them too.

**Handing group `g` from A to B** (`groups/transfer.rs`), each round:

1. **T1** reads A's row, *before* the group, so a later write of that row
   is conditional on a version read while A still owned `g`.
2. **T2** reads the group: active (`404`), owned by A (`403`), and the
   limits B and A would pass (`403`). An unfinished transfer the old
   release left is settled first (below).
3. **T3** gives A the row they will hold. None: create it `pending` (no
   membership). A dead (`leaving`) one: delete it. An unversioned one:
   stamp it. Each is followed by T1 again. One with a version is
   **written whole**: active, the former owner's role (`admin`), the
   group's nickname and `joinedAt` for A, marked, under the version T1
   read. It is written even when it already reads right: the new version
   stops an older stalled write of that row.
4. **T4** reads B's row (`404` unless active; an unversioned one is
   stamped first) and **marks** it under its version as read, keeping the
   row as written.
5. **T5 commits**: one compare-and-set of the group, guarded on its being
   active, owned by A and at T2's revision: owner B, B's nickname and
   `joinedAt` from T4's row, `owner_since`, revision + 1. B's row stays,
   dormant. Nothing is left to do after it.

Any write known to have missed starts the round over from T1. Every
round, re-read and stamp costs one of `ROUNDS` (8); once spent, `409`.

**Edits and removals of one member W** (kick, leave, role, nickname;
`groups/removal.rs`, `groups/member_edits.rs`):

1. **W1** reads the group: active, and W not its owner (a kick or a role
   change of the owner is `403`, a leave by the owner `409`, the owner's
   own nickname is N below).
2. **W2** reads W's row and judges it: the caller's own checks first, then
   the role rule and the limits. No active row is `404`, only once the
   caller's own checks have passed (an outsider changing their own
   nickname is `403`). An unversioned row is stamped and read again.
3. **W3**, only for a *marked* row: read the group again and **fence** it,
   moving its revision, guarded on its being active, not owned by W, at
   the revision just read. A transfer that read the group before can then
   no longer commit.
4. **W4** is the one write: the new role, the nickname, or `leaving`,
   unmarked, under the version W2 judged. A row whose version changed
   meanwhile is not written: W1 again.
5. **W5** (removals) deletes the dead row, guarded on `leaving`; if it
   fails the sweeper deletes it.

An unmarked row never touches the group, so an ordinary kick or edit costs
what it did; an old release's row costs one stamp and one fence, once.

**The owner's nickname (N)** is one compare-and-set of the group on its
revision and owner, moving the revision (`owner_store.rs`). It takes no
claim (`claims.rs`), and neither do the commit and the fence: a transfer
stalled anywhere must not hold up a removal for a lease. `PATCH` of the
group keeps its claim.

**Why it holds.** A commit at revision r marked the target's row after
reading r. A removal or edit of that row either read the mark, and fenced
first (if before the commit, the commit misses; if after, the fence sees
the new owner, or misses on the revision), or read an older version, and
its write misses because T4 replaced it. Between T3 and T5 the former
owner's row can change only by a write that cannot pass W1 or W3 while A
owns the group, or by one guarded on a version T3 replaced. A statement
that lands late lands once, under its original guard, so it is the same as
its sender having stalled before sending it. Whoever became owner by
transfer keeps an active row, so a row absent after a group read that did
not name the actor owner is one of someone who was not a member at some
instant meanwhile. Nothing waits for another operation: from any state, a
fresh transfer and a fresh removal, alone, succeed.

**Unknown outcomes** (decision 0014, "Outcomes"). A write whose answer is
lost is never sent again (`write_one_object` resends only a copy the
server reported had no effect, which is then a known miss), and the
operation never starts over after it:

| write | proven by | not proven |
|---|---|---|
| stamp, T3a, T3d, T4, W4, J2 | the row read once more bears the version this send built | `503` |
| fence (W3) | the group read once: active, past the revision guarded on, not owned by W | not active `404`; owned by W, W1 again; else `503` |
| commit (T5), N, settle, T3b | nothing: the same picture can come from another request's identical write | `503` |
| W5 | not needed | success |

A proven T4 mark on a row that is no longer active is `503`, never a
commit (recorded below). Every write that could be visible (T5, W4, N, the
activation of a join, settle, the delete's first write) is announced to
the members concerned unless it is known to have missed (`detached.rs`).

**Rows the old release left** (`legacy_transfer.rs`; deletable once that
release is past rolling back to and every row is stamped). Unversioned
rows are stamped by the next write. An old release's unfinished transfer
(`transfer_from` and `transfer_id` set on the group) is *settled*: one
compare-and-set of the group on its revision and that id, that takes the
owner's nickname from the new owner's row if the row still bears that id,
clears both fields and moves the revision. The row stays, dormant. A
transfer, an edit or removal, the owner's nickname and the sweeper settle;
readers and joins do not (below). Nothing sets those fields again.

**Choices made where the design left room** (each the conservative
reading):

- *Readers and joins don't settle.* Settling is a write, and every write
  runs in a detached task under the edits permit; a reader that wrote
  would break that. A reader reads the committed owner as it stands; the
  sweeper settles within a pass.
- *A join's J2 that is known to have missed is J1 again* (one round), so a
  join racing another of the same actor answers "already a member", not
  `409`.
- *An absent target is `404` only after the caller's own checks*, so a
  caller who may not act learns nothing about who belongs.
- *A proven T4 mark on a row no longer active is `503`*: proven written,
  but no longer a row the group may be handed to; never committed on.
- *A former owner's row found `ended` at T3 is `404`*: only a deleting
  group's rows are ended, and T2 read it active.
- *A take-back that finds the owner is `503`*, slot kept: its own W4 is
  not known to have written.
- *`unconfirmed()` answers as `DbError::Query`*, i.e. `503`, never a
  refusal.
- *`remove_member`* (the provider's own seam) ends an active or pending
  row through the removal's rules; no row is success; the owner is `409`.
- *The owner-write grep exempts `Group.create`*: creating a group sets an
  owner but changes none.
- *An unknown J3 delete keeps the slot* (`503`): nothing proves J4 could
  not have activated it (decision 0019).
- `schema.rhype`'s comments on `transfer_id`, `transfer_from` and the
  membership row still describe the old protocol; the schema is unchanged
  in this release, so they are corrected with the next schema change.

**How it is tested** (over a real rhypedb-server). The design's tables
are generated (`tests/common/protocol*.rs`, `stall.rs`): every query an
operation sends is a gate. `protocol_one_stall` holds each operation at
each gate with one or two others, whole or cut off, in the gap;
`protocol_two_stalls` holds two; `protocol_lost` loses each write's
answer, request, or delivers it late. Every run is judged on the
invariants as the stored state and the answers show them, then a fresh
transfer and removal must succeed. CI runs fixed samples of the tables
of one and two (the table of one alone is 68,460 runs); the whole table
of one and wider samples of two and three run by name. The history's
failures and the design's mutants each have a named test
(`protocol_known*.rs`), and every guard of the protocol's writes was
mutated (58 mutants): each fails some test, except the two the design
expects to be invisible (the delete's revision guard and bump) and ten
equivalent ones, guards another guard already implies (for example, a
check of a status that the version guard fixes).

### `member.updated` and the commit→hold window

Decision 0010's window is closed the way decision 0017 closed it for
messages: `Hub::member_updated` delivers through
`Hub::publish_to_group_readers`, the group-wide form of
`Hub::publish_to_readers` (`ws/live.rs`). After the change's commit it
reads the group's active channels, the group and the subscribers' roles
afresh, the group and the roles once per event rather than once per
channel, and delivers on each channel only to those who can read it now.
Both forms decide through the same `Audience` code, so the access rule is
written once. `Hub::publish_to_group_readers` also requires that the
member list shows the member to the subscriber (`Groups::member_listing`,
then for a non-member the member's privacy through `MembershipPrivacy`,
read once per event for all the non-member subscribers). So it reads roles
even for a channel anyone can read, where a message event needs none. The
audience of message events is readability alone.
An event published just after a revoking commit therefore never reaches
the revoked subscriber, whether or not the group follower has applied the
change yet. It publishes `{groupId, member}` this way and also sends it
to the member's own connections. Every membership
change still announces `AccessChange::Member`, so leaving, kicks and
demotions end subscriptions with `access_revoked`. Nickname changes
announce it too (they used not to). The
event is sent from the change's own task, and after an unknown outcome
carries the member as read afterwards (decision 0014, "Outcomes").

**The group is read before the roles, for both kinds of event.** A kick,
leave or demotion committed before the roles are read is then always seen.
The other order would pair an old role with a newer policy or owner, and
so admit someone who could not read the channel at any time (kicked, then
the channel's `view` widened). Two prices are paid for it. A transfer
committing between the two reads pairs the new owner with a dormant row,
which the roles' read ignores, so they are in neither. And a channel or group closed between its read
and the roles' is judged open still. So once the roles are read, the group
and the channels are read again. If a revision moved, the whole check runs
again, subscribers and channels included, at most five times, after 5, 10,
20 and 40 ms. A message event waits under its channel's write lock, so a
group that keeps moving delays that channel's writers by those 75 ms more,
and no other channel or connection. If it moved
every time, the event goes to no subscriber (fail closed, logged), and the
connections it might have reached are closed with `1013` so they reconnect
and re-read (`ws/live.rs`; for `member.updated`, all but the member's own,
and every channel subscription taking it if the group's channels cannot be
listed). A connection subscribed only to direct conversations is spared even
then: no group event is published on a `dmId` topic, so it can miss none.
`tests/ws_member_reads.rs` forces these interleavings, and
`tests/live_fail_closed.rs` fails the check under a real message post and a
real call join.

**Who can make the check run out, and why that is accepted.** Only a write
that moves the group's or a channel's revision restarts the check: an edit
of the group or a channel, an ownership transfer, a change of the owner's
nickname, or the fence of a row a transfer marked (at most one per prepared
transfer). Every one of these is the owner's or a `manage` admin's. Joins,
leaves, role changes and other members' nicknames write only membership
rows, which the check reads but does not compare. So the one way to make
every check of a busy channel run out, and close its subscribers with
`1013`, is for an administrator of that group to keep editing it, a write
landing inside each of the five windows (75 ms). That is no power they
lack: a change of the channel's `view` ends the same subscriptions at once
(`unsubscribed {reason: "access_revoked"}`), and a kick ends them for good.
It reaches only the subscribers of that group's channels, who reconnect and
re-subscribe, checked afresh, under the per-client connection and command
limits. When an undecided check only dropped the event, the same edits made
it miss them silently, which is the failure the close exists to prevent.
Coalescing access re-checks per group would not help: the check runs out
because the revisions keep moving, so the only lever is to slow the
administrator's own writes, which is a rate limit on group edits generally,
not a property of live delivery.

Each channel's event has an id of its own, and so has the member's own
copy: an event's `id` must be unique within a connection (§7.1), and one
connection may subscribe to several of the group's channels.

### Joins finished in tasks of their own

A join writes only its own row (`groups/join_flow.rs`):

1. **J1** reads the group and the actor's row: the owner and an active
   member already belong; a `pending` row is another join's (`409`); a
   dead (`leaving`) row is deleted.
2. **J2** creates the row `pending` (no membership) under an id of the
   join's own and a fresh unmarked version. A known miss is J1 again.
3. **J3** reads the group again and judges the admission and the limits.
   Refused, the join deletes its own `pending` row: before the
   activation is ever sent, only the activation could make it a
   membership.
4. **J4** activates the row, guarded on the join's id and `pending`, sent
   once, announced.
5. **J5** judges again (the actor's membership count, the admission); a
   join that no longer holds is taken back (*Ending a membership*).

An unknown activation is taken back, then answered `503` whatever that
finds. What an invite's slot needs before it is given back is in
decision 0019.

A join's activation and settling, and all of a redemption from taking its
slot on, run in tasks that outlive a dropped request. Graceful shutdown
waits for them (`Groups::flush`), after the HTTP server has drained and
before the notification queue, so each is announced or taken back.

The activation is guarded as every visible write is (decision 0014,
"Outcomes"): announced unless known to have missed. One that failed with
an error that had no effect (`Contended` after its retries) is such a
miss, answered as an activation that found nothing (`409`, retry), not
settled as if it might have landed. What the joiner sees: that join
answers `409`, and its pending row stays, since nothing on that path
deletes it (`join_flow.rs`, J4). Until the sweeper removes it,
a retried join finds that row (`write_pending` refuses a second row for
the key, and the actor has no active one) and also answers `409` ("the
membership is being recorded; retry"). The sweeper deletes pending rows
older than `PENDING_TTL` (600 s) on its pass every `SWEEP_INTERVAL`
(300 s), so retries may keep getting `409` for up to about 15 minutes
after the first attempt, and the row counts toward the group's member
limit meanwhile. Other group changes run in tasks of
their own too, under a separate permit pool (decision 0014).

Nothing else bounds these tasks: a client that sends a join and drops the
connection frees every slot its connection held, and could pile them up as
fast as it can sign. So at most `MAX_JOINS_AT_ONCE` (256, over all callers)
run at a time, and one more is refused before it writes anything: `503` with
`Retry-After`. A redemption and the join within it count once. Each actor,
and each remote provider, holds only a share of them; past it the answer is
`429` (decision 0026).

**A whole shutdown ends within 10 s of the signal** (`shutdown.rs`). Every
step ends by a time counted from the signal: the HTTP server (2 s of it for
WebSockets) at 4 s, these tasks at 7 s, the notification queue at 8 s, the
push queue at 9 s. jkbase itself sends no signal: it stops an app by killing
its VM, so there it never runs, and what it would have drained is recovered
as after a crash. The 10 s is what other supervisors commonly allow.

### Ending a membership

A membership ends by W4 writing its row `leaving`, under the version the
removal judged (*Ownership transfer*, W1 to W5). So:

- A removal ends only the row it judged: a role changed, a rejoin's row,
  or the row a former owner was handed back is written under another
  version, and the removal's write misses and judges again. A kick
  therefore never ends a role it was not judged against.
- A `pending` row (a join still being recorded) is no membership: a kick
  or leave finds no member (`404`) and leaves it to its join. A `leaving`
  row is dead: nothing revives it, the next write of that member deletes
  it, and so does the sweeper.
- A removal of a row a transfer may have marked fences the group first,
  so a removal that answered success has no later write that could bring
  that membership back, nor make the person the owner.
- No row is `404` only after a group read that did not name the actor as
  owner, and whoever became owner by transfer keeps an active row: so the
  actor was not a member at some instant during the request. A kick or
  leave may still be answered just after a join by the same actor.
- Not covered: the caller's own role and the group's policy are judged
  before the write, so a kicker demoted, or a role redefined, after the
  last judgement still completes that kick.
- A join taken back (`B`) is a removal judged by the join's id instead of
  the role, at every read of the row, and also ends a `pending` row. It
  answers the refusal only if its own W4 is known to have written;
  otherwise `503`, and a redemption keeps its slot (decision 0019).

### Who belongs to what

An actor's groups take several reads: the groups they own, their rows, and
those rows' groups. Ownership can move between any two, so `belonging.rs`
(the group list, `sharedGroups`, the membership listing) reads them so that
no group is missing for it:

- The owned groups are read before the rows and again after. A group handed
  to the actor in between is in the second read even if their row is gone.
- Only the second read says what they own. A group in the first and not in
  it was handed on or deleted, and the rows may be too old to say which, so
  the rows and what they own are read again (at most 5 rounds, then the read
  fails). A group they lost is neither listed nor shared by them.
- A row's group that turns out to be the actor's own is listed as owned.
- A group found by several reads counts once, and a row in a group the actor
  owns is not counted as a membership, whichever read showed that they own
  it. The limits on joins and transfers count the same way
  (`membership_count`).
- One group's entry (`hosted_entry`) that finds no row reads the group again
  before answering that there is none.
- A group whose stored row does not decode is still listed to its owner. It
  fails what must know who may see it (`sharedGroups`, the membership
  listing).

Not covered, in these and in one group's entry: a group handed to the actor
and back, both between two reads. It may be missing from that answer.

### Where someone stands

One actor's standing in one group (`placing.rs`: the group, its channels and
what may be done in it), who of several may read a channel (`readers_among`)
and the member list are answered as of one moment. The group is read, then
the rows, then the group again. A change of owner, role definitions, tier or
policy moves the group's revision, so at one revision both times the owner
and the policy were those when the rows were read. Otherwise all of it is
read again, at most 5 times, after 5, 10, 20 and 40 ms.

- If it moved every time, reading takes the actor for an outsider, and no
  one for a reader of the channel; acting on the group, and its member list,
  answer `409`. A member can so be refused a read of a group under constant
  change, but no one is granted what no moment granted.
- The second read is one read more for a member, and for a signed outsider.
  The owner and anonymous viewers are placed by the first read alone, and a
  channel open to anyone needs no rows. `GET` of a group takes no more than
  before: the row that placed the caller is the one it shows.
- A channel's own tier and `view` are read once, outside this.
- A join of someone handed the group since it was read answers that they
  already belong: the group is read again once the row is written, and the
  row is taken back before it counts. One more read for the provider's own
  additions; every other join read it there already. (A join refused before
  its row is written, by a limit, is still answered by the first read.)

## Consequences

- An owner's row is kept, dormant. Every membership read and count
  ignores it, and `GET /api/me/groups` skips rows where the actor owns the
  group.
- A leave, kick or edit of someone a transfer may have marked moves the
  group's revision (the fence), and so does a change of the owner's
  nickname. The revision is
  internal, so the only cost is a retry for a group edit racing it.
- Reading a whole list costs time proportional to the group's size. If a
  limit grows, rhypedb ordering or a materialized order will be needed.
