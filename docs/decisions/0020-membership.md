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
2. **The list is for members.** A signed non-member gets `403`, even for a
   `public` group, and an unsigned request gets `401`. We don't use
   §5.7's MAY to leave hidden members (§6 `membershipVisibility`) out of a
   group's own member list: every member sees every member. Exposing a
   public group's list to non-members would be one function
   (`roster::outsiders_may_list`). The route and `member.updated` (default
   8) share one decision, `Groups::may_list_members`.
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
   lost-conn/ofscp#46): so only members, even where outsiders subscribe to
   a `public` channel. The member's own connections always get it.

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
  them. The owner has no row, so the owner's nickname is
  `Group.owner_display_name`. Writing it is a revisioned edit of the
  group: it claims the next revision and bumps it (compare-and-set on the
  revision and the owner), though `updatedAt` stays, since no field of the
  group itself changed. If the owner hands the group on before the write
  lands, the nickname goes to the membership row the transfer gave them.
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
  `MAX_MEMBERSHIPS_PER_ACTOR` for the other just before its commit
  (`403`). It cannot take itself back after committing; a group create or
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

A transfer from owner A to member B touches three objects: B's old
membership, A's new one, and the group. Each attempt runs, under one
transfer id (`xfr_…`; `groups/transfer.rs`):

1. **Mark B's row** with the transfer id (`Membership.transfer_id`),
   `404` if B has no active membership.
2. **Read the group** afresh (finishing any earlier transfer), and check
   the limits above.
3. **Write A's row**: an active `admin` membership with A's nickname and
   A's `joinedAt`, and no mark. While A owns the group every read and
   count ignores it (standing checks the owner first), so a crash here
   changes nothing anyone sees while A owns it.
4. **Check B's row** is still active. This comes after the read in
   step 2, which is what lets a removal fence the transfer (below).
5. **Commit**: one compare-and-set of the group under the next revision's
   claim, guarded on the revision and the owner as read in step 2. It sets
   `owner = B`, B's nickname and `joinedAt` as the
   owner's, and `transfer_from = A`, `transfer_id`. Both A and B are
   announced (`AccessChange::Member`) unless the write is known to have
   missed (decision 0014, "Outcomes"); an unknown outcome is `503`.
6. **Finish**: if B's row (found by key *and* transfer id) holds a
   nickname other than the group's, carry it to the group, guarded on the
   group still carrying the transfer id; delete the row carrying the id;
   clear `transfer_from`/`transfer_id`.

Recovery and races:

- Every membership endpoint first finishes a committed transfer the group
  records (`Groups::settled_group`), and so does each sweeper pass. A
  transfer that has not committed is not waited for.
- **A late finisher never deletes a newer row.** It deletes only the row
  carrying its transfer id. A later transfer away from B resets B's row
  with no mark, and a rejoin writes a fresh row with none. Finishing
  never writes A's row, so finishing cannot undo B demoting or kicking A.
  (That covers finishing only; see *What removal assumes of transfers*.)
- **Nicknames.** Every rename of the owner bumps the revision under its
  claim, so the commit's guard is the revision alone. A
  nickname A sets after step 2 fails the commit, and the retry (on the new
  revision) carries it to A's row. A rename that finds the
  transfer holding the next revision's claim waits for it; if the transfer
  then commits, the rename lands on A's new row. An earlier design guarded
  the commit on the nickname instead, without bumping the revision. A
  rename between the read and the commit then failed the commit while the
  revision stayed put, so the retry found its own claim still leased and
  every group edit, transfer and fence answered `409` for `LEASE_SECS`.
  - Groups created before `owner_display_name` was written at creation
    have no such field. Production has such groups, so their path stays:
    no backfill. A guard on the revision covers them like any other
    group, so they no longer need a path of their own.
  - A nickname B sets on their old row after step 4 is carried over as
    step 6 describes. B's own write, seeing that B now owns the group, finishes
    the transfer first and then
    writes the group, so no finisher still running overwrites it.
- **A claim whose write wrote nothing is released** (claims.rs,
  `GroupStore::release`), for every claimed edit: group and channel
  PATCH, transfer commit, fence and owner nickname. A write that misses
  without the revision moving (it lost a conflict with an unclaimed write,
  say) would otherwise leave the retry facing its own leased claim. The
  release deletes only the claim with that key and stamp. It is safe
  because the compare-and-set on the revision, not the claim, refuses a
  stale edit.
- **A join touches only its own row** (`groups/join_store.rs`). A
  membership row can go while its join is still running (a pending one
  expires, an active one is kicked or left, and a removal deletes a pending
  row it finds), and the actor may then join again. So the row an earlier
  join finds under the same key need not be the one it wrote. Each join
  therefore writes its row with a `join_id` of its own,
  and its activation and take-backs are guarded on it. Before the
  activation a take-back deletes only a pending row; after it, it goes the
  way of any removal (below), announced, and looks until the row is gone,
  so an activation that lands late is taken back too. A former owner's row
  made ready by a transfer drops its `join_id`.
  A pending row with no `join_id` (written before the field existed) is no
  join's: nothing activates it, it holds off a join of that actor (`409`)
  as any pending row does, and the sweeper deletes it after `PENDING_TTL`
  (`tests/schema_upgrade.rs`).
- **Leaving during a transfer** (`groups/removal.rs`). Removing a member
  (leave or kick) first makes the row `leaving` in one guarded write,
  which answers the row as it was. While `leaving` it is no membership,
  can't be marked, and fails step 4. If that row carried a mark, the
  remover fences the group: it bumps the revision (claim plus
  compare-and-set, guarded on the owner) so that a transfer that passed
  step 4 before the row was retired, having read an older revision, can no
  longer commit. Then it deletes the row, guarded on its status still
  being `leaving` and its stamp the one the retire wrote. A removal that
  stalled past `PENDING_TTL`, whose row the sweeper already deleted, so
  never deletes a row a rejoin wrote since. If the fence fails, the row is
  put back (guarded the same way). A failure to put it back is logged, and
  the fence's error is the answer; the sweeper deletes the `leaving` row.
  With no active row to retire, a pending one (a join still being
  recorded) is retired the same way, but deleted rather than put back if
  that fails. If the transfer committed first and B owns the group, the
  row is made active again for the finisher, and the removal answers
  `409`. A row without a mark can be the one step 3 wrote
  for an owner B, so the owner is read (*Ending a membership*). The sweeper
  deletes `leaving` rows a crashed remover left (older than
  `PENDING_TTL`). Until then such a row blocks a rejoin with `409`.
- **What removal assumes of transfers.** By itself a removal ends only the
  row it retired, and one that fenced stops every transfer that had passed
  step 4 by then. That its success also means the person neither stays nor
  becomes the owner by a transfer already under way is *not* guaranteed at
  present. It relies on transfers keeping their rows and marks
  consistent, which they do not yet fully enforce. A reworked transfer is
  to.
- A stray owner row left by an attempt that lost or crashed is ignored
  while its actor owns the group, and the next transfer from them resets
  it.

### `member.updated` and the commit→hold window

Decision 0010's window is closed the way decision 0017 closed it for
messages: `Hub::member_updated` delivers through
`Hub::publish_to_group_readers`, the group-wide form of
`Hub::publish_to_readers` (`ws/live.rs`). After the change's commit it
reads the group's active channels, the group and the subscribers' roles
afresh, the group and the roles once per event rather than once per
channel, and delivers on each channel only to those who can read it now.
Both forms decide through the same `Audience` code, so the access rule is
written once. `Hub::publish_to_group_readers` also requires that
`Groups::may_list_members` lists the member to the subscriber, so it reads
roles even for a channel anyone can read, where a message event needs
none. The audience of message events is readability alone.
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
committing, and deleting the new owner's row, between the two reads leaves
the new owner in neither. And a channel or group closed between its read
and the roles' is judged open still. So once the roles are read, the group
and the channels are read again. If a revision moved, the whole check runs
again, subscribers and channels included, at most five times, after 5, 10,
20 and 40 ms. A message event waits under its channel's write lock, so a
group that keeps moving delays that channel's writers by those 75 ms more,
and no other channel or connection. If it moved
every time, the event goes to no subscriber (fail closed, logged).
`tests/ws_member_reads.rs` forces these interleavings.

Each channel's event has an id of its own, and so has the member's own
copy: an event's `id` must be unique within a connection (§7.1), and one
connection may subscribe to several of the group's channels.

### Joins finished in tasks of their own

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
deletes it (`member_ops.rs`, `finish_join`). Until the sweeper removes it,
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
`Retry-After`. A redemption and the join within it count once.

**A whole shutdown ends within 10 s of the signal** (`shutdown.rs`). Every
step ends by a time counted from the signal: the HTTP server (2 s of it for
WebSockets) at 4 s, these tasks at 7 s, the notification queue at 8 s, the
push queue at 9 s. jkbase itself sends no signal: it stops an app by killing
its VM, so there it never runs, and what it would have drained is recovered
as after a crash. The 10 s is what other supervisors commonly allow.

### Ending a membership

Whether a membership has ended is never inferred from a delete or from a
row's absence (`removal.rs`). A delete does not say whether it found the
row, and an absent row can have been an owner's for a while: a transfer to
them deletes it, and handing the group on writes them another. So:

- A row is taken by an update that says whether it found it, whether active
  or pending.
- A row a transfer had marked is fenced. For any other, the owner is read:
  an owner handing the group on has a row before the commit, and taking it
  ends nothing (`409`; a row that was active is put back). Either is then
  confirmed still there by another such update. If it is not, a kick or
  leave answers `409`, and a join does not know that it left no membership.
- No row is an answer only between two reads of the group at one revision
  with another owner. A change of owner always moves the revision, so the
  actor did not own the group when their row was looked for either, and
  was not a member at that instant. If the revision moved, it looks again,
  as for a held row. What happens after that instant is not covered: a
  kick or leave may be answered just after a join by the same actor.
- A kick ends only a row of the role it was judged against: the role is
  part of the filter of the write that takes the row, so neither a role
  change nor a row written meanwhile (a join's, or the one handing the
  group back leaves) is ended on a judgement of another. If the target's
  active row has another role, the kick judges everything again (group,
  standing, owner, row, subset rule), at most `UPDATE_ATTEMPTS` (5) times,
  then `409`. A pending row of another role is neither ended nor proof of
  absence; like a held one it is waited for, and judged if it becomes
  active. Not covered: the caller's own role and the group's policy are
  checked before the write, so a kicker demoted, or a role redefined, after
  the last judgement still completes that kick.
- A row a concurrent removal holds is waited for (300 ms in all, then
  `409`), because that removal may put it back.
- A join taken back that finds its row gone does not know either, so a
  redemption then keeps its slot.
- All of this is about the row. That no transfer under way brings the
  person back, or makes them the owner, is assumed (*What removal assumes
  of transfers*), not ensured here.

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

- A stray owner row can exist. Every membership read and count ignores
  it, and `GET /api/me/groups` skips rows where the actor owns the group.
- A leave or kick of someone a transfer has marked bumps the group's
  revision, and so does a change of the owner's nickname. The revision is
  internal, so the only cost is a retry for a group edit racing it.
- Reading a whole list costs time proportional to the group's size. If a
  limit grows, rhypedb ordering or a materialized order will be needed.
