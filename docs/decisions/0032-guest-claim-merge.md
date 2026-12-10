# 0032: Guest claim and merge

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §4.8.1 (upgrading a guest), §4.1.1 (registration modes, for
  claim), §5.7 (*The group's owner*, `member.updated`), §10.3 (push
  bounds), §7.1 (idempotency keys, close code `4003`). Spec main,
  including lost-conn/ofscp#68 (merged read markers) and
  lost-conn/ofscp#69 (expired guests may upgrade).
- **Builds on:** 0031 (guest accounts).

0031 gave the provider guests. This change lets a guest keep what it did:
`POST /api/me/claim` turns it into a full account with a new handle and
password, and `POST /api/me/merge` folds it into an existing account
authenticated by that account's password.

## Decisions

### Order of the checks

- **Claim** (`upgrade/claim.rs`): the registration mode first
  (`403 registration_closed`, `403 invite_required`, through the same
  `usable_invite` that registration uses), then `400` (handle grammar,
  `guest_` prefix, the same handle, password length, `displayName`
  control characters), then `409` (the caller is not a guest, the handle
  is taken). The invite is checked before the handle, so a closed provider
  says nothing about which handles exist.
- **Merge** (`upgrade/merge.rs`): `409` when the caller is not a guest or
  names itself, then the rate limits, then the target's authentication.
  An unknown handle, an invalid one, an account without a password (a
  guest) and a wrong password all take login's path (the same backoff
  and the dummy Argon2 verification) and answer the same `401`. The
  disputed-ownership `409` would come after it.

### Merge is rate-limited as login is

Merge verifies a password, so it gets login's limits and one more:

- **Per source:** the same `AuthLimits` `Charge::Auth` budgets login
  charges (per client and per IPv6 /48, keyed by `ClientKeys`), so merges
  and logins from one source share one budget.
- **Per guest:** `Upgrades::per_guest`, 5 at once refilled at 5 a minute,
  keyed by the guest's canonical actor. Guests are cheap to make, so the
  per-source limit is what bounds a guesser who makes many; the per-guest
  one bounds a guest that spreads its guesses over many targets, which
  the per-target backoff alone would not.
- **Per target:** login's failure backoff, as before.

Each answers `429` with `Retry-After`.

### Expired guests may upgrade

lost-conn/ofscp#69: a guest past its `expiresAt` that has not yet been
revoked MAY claim or merge, and the provider MUST NOT refuse it for the
expiry. The claimed account carries neither `guest` nor `expiresAt`. A
revoked guest cannot sign at all.

The guest sweeper must not revoke a guest mid-upgrade. Disabling an
account is a compare-and-set that skips a frozen (`upgrading`) row, so
neither the sweeper nor an admin can revoke a guest once its upgrade has
frozen it: the sweeper leaves it, and the admin API answers `409` ("being
claimed or merged; retry shortly"). If the upgrade is refused, the guest
is unfrozen and the next sweep revokes it.

### A durable upgrade, resumed after a crash

rhypedb has no multi-object transactions, so an upgrade is a sequence of
idempotent steps recorded in a `GuestUpgrade` row (unique on the guest's
handle):

1. **Starting** (merge only): nothing yet, but the guest is frozen.
   Like the next two stages it can still be refused.
2. **Reserving** (claim only): a `User` row for the new handle with
   `pending: true` and `claim_of: <guest>`. A `@unique` create, so two
   claims of one handle cannot both win; registration treats it as taken.
3. **Redeeming** (claim on an `"invite"` provider): the invite use is
   recorded under the claimed handle.
4. **Rekeying**: every step of the registry (below), twice.
5. **Finishing**: the guest's tombstone (`UpgradedGuest`) is written,
   then the claimed account becomes active (taking the guest's profile,
   creation time and disabled state), or the merged guest is deleted. The
   request answers here.
6. **Settling**: the record stays for one more registry pass (below),
   then is deleted. The tombstone stays for good, and so do its watch
   passes (*Writes that land late*).

Before any step the guest is frozen: its status becomes `upgrading`, so
it cannot sign, its keys are dropped from the verifier's cache and its
WebSocket tokens are revoked. Stages 1 and 2 can still be refused (the
handle taken by a live registration, the invite used up, the guest
disabled meanwhile): a refusal releases the reservation, unfreezes the
guest and deletes the record. The refusal is first written as the
record's stage (`refused:handle_taken`, `refused:invite_required`,
`refused:revoked`), so a crash part-way through undoing it is undone by
the sweeper and never completed. A guest disabled between its request's
signature check and the freeze is caught here: the freeze finds it
disabled, and the upgrade is refused with the guest left disabled. From
stage 4 on an upgrade is only ever finished.

A retry of the same request resumes it; a different request while one is
in flight gets `409`. `Upgrades::sweep_forever`, started by `main`,
resumes every record idle for more than two minutes. A frozen guest
cannot retry by itself, so after a crash the sweeper finishes for it.

The sweeper reads unfinished upgrades and settling ones apart, the
unfinished first, a batch of each per pass, and touches each record it
takes before working on it. So no number of settling records can keep a
crashed upgrade from being resumed, and a record whose attempt fails
leaves the two-minute window, letting the next pass reach the others
(rhypedb at our pinned commit cannot order by `updated_at`, so the touch
is what makes the batches fair).

### Writes that land late

A request already past its signature check when the freeze began, a
WebSocket command already running, or a notification job that read a
membership before the re-keying, can write a row naming the guest after
both passes, or after the guest is gone. Nothing an upgrade can wait for
bounds this: a notification queue that is never empty on a busy provider
(waiting for it to drain may never end), a request on another node. So
correctness does not wait. Late writes resolve through a **fence** at
the store layer:

- **Every write that stores an actor declares it** (`Ql::actor`, or
  `Ql::names` for actors inside a JSON list, such as privacy lists). The
  database notes the guest actors a write declared once its round trip
  is over, in the task that ran it, so a caller cancelled mid-write
  cannot skip the note (`db::named`). A write whose round trip failed
  is noted too (other than one on a connection found closed, which sent
  nothing): it may still have been applied. The rekey registry's tables
  are the ones whose writes declare: a new table that names actors adds
  a step and declares its writes. **Nothing in a query's type says which
  literals are stored**, so builds with debug assertions (every test
  run) check each write before it is sent (`db::declared::check`). The
  check goes by field, not by text: `upgrade/actor_fields.rs` lists, per
  covered table, the fields that hold actors and where in the value they
  are (the whole value, given words of a space-joined key, or a JSON
  list). Every guest a write stores in one of those fields, outside its
  `filter(…)` clauses, must be declared, or the write panics. What a user
  wrote (a message body, a reaction's name) is never in an actor field,
  so text such as "hi guest_bob" is never taken for a guest. Unit tests
  keep the list true to `schema.rhype` (every field named exists) and to
  the registry (every covered table has its fields). A store that forgets
  a declaration fails every test that drives that write.
- **The fence** (`upgrade/fence.rs`, `Upgrades::fence_forever`, started
  by `main`) takes the notes in batches and looks the local guests up:
  one with an upgrade in flight, or a tombstone, gets one more registry
  pass under its turn. Because the note is made after the write, the
  look-up comes after it: either the upgrade had not begun when the
  write landed, and its own passes re-key the row, or the fence finds it
  and its pass comes after the write. An upgrade still in flight is
  driven on (its passes come after the write). A settling one is marked
  owed another pass (a fresh `rev`, and touched) before the fence's own
  pass; a finished one, whose record is gone, is given a fresh
  `Settling` record first. **Either way the record is left settling**,
  never deleted by the fence, so the sweeper runs one more pass once it
  has been idle for `RESUME_AFTER_SECS` (below). A write noted because
  its round trip failed may be applied after both: the watch (below)
  re-keys it whenever it lands.
- **Notes taken are handed out as a guard** (`db::named::Taken`) that
  puts back what was not handled when it is dropped: a fence stopped
  part-way loses no note.
- **The tombstone** (`UpgradedGuest`, written before the guest's row is
  deleted) maps the guest to the account it became, for good, so a write
  however late still resolves, and carries the guest's watch schedule.
  No new guest is ever given a tombstoned handle.

Two alternatives were set aside. Refusing or rewriting the write at
write time needs a look-up before every write that names a guest, on
every hot path; and a write rewritten to the target skips the target's
own rules (its follow cap, a clashing reaction), which the re-keying
steps already apply. Re-keying after the write reuses those steps.

**The settling pass** remains, for promptness: the sweeper runs one
registry pass once a settling record has been idle for
`RESUME_AFTER_SECS` (two minutes), and deletes it. The final pass reads
the record's `rev` and when it was last touched first: one touched since
the sweep's cutoff is left for a later sweep, and the delete is
conditional on `rev` (every record written gets a fresh one), so a fence on another node that owed the record a
pass while the final one ran keeps it for one more.

**No interval bounds a late write.** A write whose round trip ended
without an answer (the client gave up after `db::QUERY_TIMEOUT`, the
connection broke, or the process died holding it) may still be applied,
and nothing tells the provider when. In rhypedb at our pinned commit
(`rhypedb-server` `run_query`), a query read from a connection first
waits for one of the execution slots (one per core, at least two), for
as long as they are busy; only then does the query governor's
wall-clock budget (`RHYPEDB_MAX_QUERY_MS`) start, and the commit (the
commit lock, the WAL sync) comes after its last check. The connection's
loop runs the query inline and notices a closed socket only when it
next reads or writes, so closing the connection cancels nothing. A
2-vCPU database whose two slots are held by slow queries can apply a
write naming a guest minutes after its caller gave up, after every pass
an upgrade could time. So nothing here assumes a bound. An earlier
version did: it required the database's budget as a secret
(`DB_QUERY_BUDGET_MS`) and timed the final pass from it, which the slot
wait and the commit both escape; that secret is gone.

**The watch** (`upgrade/watch.rs`) is what makes a late write always
repaired. Every tombstone carries a schedule, `watch_due` and
`watch_every`: its first pass is due `WATCH_FIRST_SECS` (two minutes)
after the upgrade finished, each pass doubles the interval up to
`WATCH_MAX_SECS` (a week), and the schedule never ends. A pass is one run
of the registry from the tombstone. So a row stored under an upgraded
guest's name, whenever its write lands, is re-keyed by the next pass
after it, at most a week later, whatever the database's load. And the
fence, which sees writes whose round trip failed too (they are noted
when it ends), starts the guest's schedule over before its own pass
(`tombstone::rewatch`), so a write that may still land soon gets passes
two, four, eight minutes later rather than a week.

- **Processes and restarts:** the schedule is in the database, not in
  memory. A sweep reads due tombstones (`watch_due <= now`, indexed) and
  takes each by compare-and-set on `watch_due` (`tombstone::claim`),
  which also puts it off by `WATCH_FIRST_SECS`: two processes never both
  double one schedule, and a process that dies mid-pass leaves the pass
  due again two minutes later. The pass runs under the guest's turn;
  passes are idempotent, so two that overlap anyway converge. The next
  interval is written by compare-and-set on the claimed value, so a
  fence's reset meanwhile stands.
- **Notes a crash lost:** a write whose note died with its process, and
  which lands after the last settling pass, is re-keyed by the
  schedule's next pass. Without the watch nothing would re-key it until
  some later write naming that guest was fenced, which, the guest being
  gone, might never happen; no write-ahead note is needed.
- **An upgrade still finishing** (its tombstone is written at the start
  of stage 5, *Finishing*) is left to its own run: the pass is put off
  two minutes. A settling one is finished and gets the pass.
- **Tombstones from before the watch** have no schedule. rhypedb's
  filters match no absent field, not even `== null`, so the sweeper reads
  the whole `UpgradedGuest` table once per process start, in ranges of
  `guest` (`db::key_range`), and gives each such row a schedule due at
  once (`Upgrades::watch_unwatched`). A tombstone an older binary writes
  after that read would stay unwatched until the next start; jkbase
  drains the old process before starting the new one, so none does.
- **A shutdown** still flushes the queues whose jobs write rows naming
  guests (joins, notifications, pushes), then stops the fence's task
  (its taken notes go back) and runs one last fence round, within
  `shutdown::FENCE` (`Upgrades::fence_at_shutdown`), so what the flushed
  jobs wrote is re-keyed at once rather than by the schedule.

Set aside:

- **A guard in the write itself**, failing a write that stores a guest
  once the guest is upgraded. rhypedb's atomic checks are per object: a
  filtered `update` or `delete` re-checks the written object's own
  fields, and security rules can read linked objects, but a `create`
  sees only its own fields. Most rows naming a guest are created, so no
  query can refuse one for the state of another row.
- **Counting each process's writes in flight** and waiting for them to
  end. A write abandoned on a closed connection is still run by the
  server (above), and one sent by a process that died is counted
  nowhere, so the count reaching zero says nothing.
- **Watching the database's change feed** (subscriptions) for rows
  naming upgraded guests. It is complete only with a rescan after every
  gap (start, reconnect, `SubLagged`), which costs what a round of watch
  passes does, and it streams every write of every covered table to the
  provider.
- **Ending a guest's watch.** Retiring a schedule would need to know that
  no write naming the guest can still be applied, which the database
  cannot say. Proposed for rhypedb: a per-query deadline that starts when
  the query is read from the connection and is checked under the commit
  lock, so a write past it is never applied. With that, a guest's watch
  could end once its deadline after the last write naming it has passed.

**Connections.** Re-keying, and finishing again, close the guest's
WebSocket connections (`Hub::revoke_actor`), which moves the access
epoch first, as a key revocation does. A handshake that verified before
the freeze and registers after the close sees the epoch moved, checks
its key again, finds it gone, and is closed with `4003`. No guest
connection outlives its upgrade, and none holds anything up.

### The re-keying registry

`upgrade/rekey.rs` holds one `RekeyStep` per group of tables, each
naming the tables it covers. A unit test parses `schema.rhype` and fails
unless every type is either covered by a step or listed, with its reason,
in `LEFT_AS_THEY_ARE`. A new table that names actors has to choose.

Re-keyed: `DeviceKey`, `PrivacySettings`, `Presence` (and third parties'
allow and deny lists naming the guest), `Group.owner` and
`transfer_from`, `Membership`, `JoinRequest`, `GroupInvite.created_by`,
`GroupInviteUse.actor`, `Message`, `MessageTally`, `ChannelLog`,
`Reaction`, `ReadMarker`, `Follow`, `GroupPointer`, `Block` and
`BlockCount` (0038), `ContactPair`, `DmPreferences`, `DmPair` and
`DmEntry` (0036), `Notification`, `NotificationFeed`,
`NotificationSetting`, `PushSubscription`, `Upload.uploader` and
`MediaUsage` (0029). The uploads move first; then the target's usage is
recounted from the uploads it owns (past its quota if need be, since the
bytes are already stored), the guest's is recounted, and the guest's row
is deleted once it holds nothing. Usage is only ever recounted from
`Upload` rows (0029), so charging the target before its rows moved
could be wiped out by any recount in between (an upload undone or
swept); recounting after the move cannot. A crash between the two
leaves the target short of the guest's bytes until the rerun recounts
it, as an uploader is between its upload's row and its charge, and no
bytes are ever charged twice.
The guest's avatar references (`UploadUse` holder `a {handle}`) then
become the target's, made afresh and sent to the sweeper to recheck:
a claimed account takes the guest's avatar and keeps holding the upload
(its reservation holds what the guest's avatar holds until the claim
finishes); a merged guest's avatar is dropped, so its upload is removed.
Message and reaction references name ids, not actors, and stay.

Message logs are found by their key (`channel_id`), which holds a
channel id or a `dmId` (decision 0036, `messages::Scope`), so a direct
conversation's messages, tallies, pending create and reactions move as a
channel's do.

A step writes through the owning module's own writes wherever that
module keeps rules on who writes its rows. Decision 0020 lets only
`groups/row_write.rs` write a `Membership` row and only
`groups/owner_store.rs` write a group's `owner`, each under the row's
version or the group's revision (a test greps the source for any other
writer). So the group steps drive the writes there, through
`groups/guest_upgrade.rs` (*Group records obey "one writer each"*
below): a membership moves under its version as read and takes a fresh
one, and an ownership moves as the group's next revision, so a transfer
prepared against the guest's row or the group as it was meets a version
it never read and stops. The contact and block stores likewise re-key a row under its `rev` and give
it a new one. Every write of a table that stores a guest declares it
(`Ql::actor`/`Ql::names`), for the fence above.

Left as they are: the accounts' own rows (`User`, `GuestUpgrade`), the
registration and settlement records (`RegistrationInvite`,
`InviteRedemption`, `AccountSettlement`), the replay store, the admin
tables (an audit names who acted then), and tables that name no user
(`Channel`, `GroupClaim`, federation policy, `KnownProvider` (its
`added_by` is an admin), `TimelineEvent`, `MediaObject` and `UploadSlot` (their upload
names the uploader), `SfuEgressMonth` (the calls egress meter, 0028)), and password resets (`PasswordReset`, 0033: a
guest has no password, so none is ever issued for one, and confirming
refuses a guest's handle). Mentions inside message text
are words a person wrote and are not rewritten.

The DM conversation tables (0036) have their step, `dms::rekey::DmRows`,
which re-derives the `dmId` of §4.8.1: a `DmPair` or `DmEntry` naming
the guest is written anew under the conversation's new `dmId` and the
guest's row deleted; one that becomes the target's conversation with
itself is dropped; where the target already holds an entry for the same
conversation, the target's stands with the stronger consent state
(`declined` over `accepted` over `request`, §6.9 *Guest accounts*). The
DM log itself still keeps its old `dmId` through a merge, and so do its
read markers: moving the log's rows to the new `dmId` is the next DM
step's (0036 *Guests*).

### Merge: the target wins

Where the target already holds the equivalent record, the guest's is
dropped: a membership of the same group (and the guest's membership of a
group the target owns), the same reaction, a follow of the same channel,
a read marker or group pointer for the same scope, a notification setting
for the same scope, a join request to the same group. The target's
privacy and presence settings are kept and the guest's are deleted
("settings are not changed").

- **Messages are never dropped.** The guest's messages take the target as
  author and are renumbered with the target's in each channel; one whose
  `(author, channel, clientMessageId)` would collide has its
  `clientMessageId` cleared.
- **Read markers** (lost-conn/ofscp#68): where both hold a marker for
  the same scope, channel or DM, the one further forward is kept, and the
  guest's is deleted. Further is by stored ordinal `n`, the message's
  creation position in its channel, so the comparison works even when
  the marked message has since been reaped. Markers that move or change
  are recounted against the target's messages (`own`, by `n`), so the
  guest's messages are the target's own. The spec leaves two things
  open; our defaults: the target is sent `read.updated` for each scope
  whose marker changed and that it can read; and a marker pointing at a
  reaped message keeps its `n` and is compared by it.
- **Memberships:** the target's wins, unless it is no live membership. A
  guest membership that is not active is dropped; a target row that is
  `leaving` (dead) is replaced by the guest's; a target row that is
  `pending` (a join in progress) makes the step wait and retry later.
- **Privacy lists:** where a third party's allow and deny lists would
  both name the target after re-keying, deny wins.
- **Blocks** (0030): the guest's blocks become the target's, and every
  block of the guest becomes a block of the target, so an upgrade never
  lifts a block. A block between the guest and the target would be a
  block of oneself and is dropped; where both block the same user, or a
  user blocks both, one block is kept, the target's. A moved block
  deletes the contact row between the two, as blocking does. Counts
  follow (0038): the target's is raised by each batch before it moves in
  and lowered by what did not; a dropped block lowers its owner's; the
  guest's count is deleted.
- **Contacts** (0030): the guest's rows become the target's, keeping
  their state and direction (a request the guest sent is the target's
  request). A row between the guest and the target is dropped. Where the
  target already has a row with the same user, pending or accepted, the
  target's wins: pending and accepted are never combined, so a merge
  never turns a request into a contact. A moved row re-checks the blocks
  after it is written, as a request does, and is dropped if either party
  blocks the other.
- **Caps:**
  - **Blocks are never dropped.** They are safety data the user already
    chose, so every block moves, even past `MAX_BLOCKS`. The limit then
    only refuses new blocks (`PUT /api/me/blocks/{userRef}`, `409`)
    while the account is over it, as its count (0038) holds every block
    moved in. Listing reads every block, past the limit too, in ranges of
    the block's `@unique` key (`db::key_range`), so no block is skipped
    or repeated.
  - **Contacts** never leave the target past `MAX_CONTACTS`, past which
    listing them fails with `500`. After each batch the target's rows
    are counted, and those the batch moved past the cap are dropped
    (requests before accepted ones), with a warning in the log.
  - The pending-request caps are not enforced on the move: past them the
    target can neither send nor receive a new request until some are
    answered, which is the state those caps already allow.
  - **Media:** the guest's uploads become the target's, and their bytes
    are added to the target's usage even past its quota; it then uploads
    nothing more until under it. Each step adds to the target before it
    takes the same off the guest, so a crash between the two counts the
    bytes twice, an over-count, never an under-count.
- **DM preferences:** the target's are kept and the guest's deleted, as
  for the other settings; a claim renames them.
- **Notifications** take new positions after the target's newest, oldest
  first, and the feed is cut back to its bound. The cut is made whenever
  the feed is past its bound, so a run resumed after the entries moved
  still makes it.
- **Follows** past `MAX_FOLLOWS_PER_ACTOR` are dropped. **Group
  pointers** move regardless of their cap, as §5.7 says. **Device keys**
  move even past `MAX_DEVICE_KEYS`: the key a client is holding must keep
  working.
- **Push subscriptions** move with their device key, keeping their
  registration times; past `MAX_PER_USER` the least recently registered
  give way (§10.3 *Bounds*).

### Ownership

No guest owns a group here: guests cannot create one (0031) and an
invite never grants `owner` (0026), so the disputed-ownership `409` is
unreachable. The fold of §4.8.1 is still implemented: a group the guest
owns passes to the target; a target that was a member keeps its
`joinedAt` and nickname as the owner's, and `member.updated` is sent for
it alone. Its membership row stays, dormant, as an owner's row does
(`groups/members.rs`: every reader takes the owner from the group and
ignores it; a later transfer rewrites it). Deleting it instead would
need a sweep of every group the target owns to be resumable, and would
touch rows of groups the merge never moved.

Only active groups are handed over; a group being deleted keeps naming
the guest until its purge (no transfer can commit on it, and its rows
are `ended`). An old release's unfinished transfer from the guest is
settled (0020), which clears `transfer_from`, rather than re-keyed.

### Group records obey "one writer each"

The upgrade writes no `Membership` row and no `Group.owner` itself
(0020, *One writer each*): `groups/guest_upgrade.rs` drives the writes
of `groups/row_write.rs` and `groups/owner_store.rs`, each round run as
the provider's own group change, under an edits permit and an
announcing guard (0014), so a membership's end or start is announced
with the write that made it, and only when that write may have changed
something.

- **H, the handover** of a group the guest owns is T2, T4 and T5 of a
  transfer: read the group (active, owned by the guest; settle an old
  release's transfer first), mark the target's active row under its
  version as read (stamping an unversioned one first), then one
  compare-and-set of the group on that revision (`hand_over`), moving
  it. An edit or removal of the target that read the mark fences the
  group, so the handover misses; one that read an older version misses
  its own write.
- **U, moving a row** is an edit of the guest: stamp an unversioned
  row; read its group, and fence it (W3) if the row is marked, so no
  transfer that read the group before can commit; then one write under
  the version as read: the row re-keyed to the target (`rekey`:
  key, actor and role, a fresh unmarked version) or deleted where the
  target's standing wins (`delete_as_read`). A target row that is
  `leaving` is deleted by `delete_leaving` and the round starts over.
- A write known to have missed starts its round over from a fresh read;
  32 of them in one run end it with `Contended`, and the upgrade
  resumes later (the sweeper, or the fence's next round). So does a
  target's join still being recorded. A round that stamped a row, or
  deleted a dead row of the target's, starts over too but is no miss:
  neither write can repeat without end. A write whose outcome is unknown
  ends the run with its error; the resumed step reads afresh, so a row
  is never dropped by mistake nor moved twice. A re-key lost in flight
  is proven by the target's row bearing its version, as every row
  write is.

### What a claimed account keeps

The claimed `User` row keeps `claim_of`, the guest it was claimed from,
so §5.7 can tell a claimed account from one of its own guests.

## Consequences

- A guest whose upgrade crashed cannot sign until the sweeper finishes
  it, up to about three minutes later.
- An upgrade's record lives on two minutes after the request answers,
  for the settling pass, and two minutes after any fence pass for a late
  write. A second claim or merge by the same guest is
  impossible meanwhile (it no longer exists as a guest).
- Every upgraded guest leaves a small `UpgradedGuest` row for good, and
  its watch runs for good: about a dozen passes in the first week, then
  one a week. A pass that finds nothing costs the registry's reads (a few
  dozen indexed queries), so a provider with N upgraded guests pays about
  N such passes a week. The sweeper runs at most 20 passes a minute,
  longest-due first, so past that a pass comes later but none is starved.
- A row stored under an upgraded guest's name after every pass is
  re-keyed by the watch's next one: within minutes when the fence saw its
  write, at most a week later when nothing did.
- A write that names a guest costs one note, and the fence one batched
  look-up of the guests noted; only an upgraded guest's costs a pass.
- An admin disabling a guest merged or claimed meanwhile gets `404`;
  one being upgraded, `409`.
- An upgrade holds a per-guest lock in memory. Two nodes could run one
  upgrade at once; every step is idempotent and the record's stage moves
  by compare-and-set, so they converge.
