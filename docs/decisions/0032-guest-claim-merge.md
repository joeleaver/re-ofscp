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

- **Per source:** the same `accounts.per_source` bucket login charges,
  keyed by the client address (`client_key`), so merges and logins from
  one address share one budget.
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
5. **Finishing**: the claimed account becomes active (taking the guest's
   profile, creation time and disabled state), or the merged guest is
   deleted. The request answers here.
6. **Settling**: the record stays for one more registry pass by the
   sweeper (below), then is deleted.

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

### Writes that land late

A request already past its signature check when the freeze began can
write one more record under the guest's name, after the two passes. The
settling pass covers it: the sweeper runs one more registry pass once
the record has been idle for two minutes and nothing can still write for
the guest on this node, that is, no HTTP request signed by the guest is
in flight (the signing middleware counts them, `signing::in_flight`), it
has no WebSocket connection, and the notification queue has flushed
(waiting at most 10 s). Until then the sweeper leaves the record. A
request on another node is bounded only by the two minutes.

### The re-keying registry

`upgrade/rekey.rs` holds one `RekeyStep` per group of tables, each
naming the tables it covers. A unit test parses `schema.rhype` and fails
unless every type is either covered by a step or listed, with its reason,
in `LEFT_AS_THEY_ARE`. A new table that names actors has to choose.

Re-keyed: `DeviceKey`, `PrivacySettings`, `Presence` (and third parties'
allow and deny lists naming the guest), `Group.owner` and
`transfer_from`, `Membership`, `JoinRequest`, `GroupInvite.created_by`,
`GroupInviteUse.actor`, `Message`, `MessageTally`, `ChannelLog`,
`Reaction`, `ReadMarker`, `Follow`, `GroupPointer`, `Notification`,
`NotificationFeed`, `NotificationSetting`, `PushSubscription`.

Left as they are: the accounts' own rows (`User`, `GuestUpgrade`), the
registration and settlement records (`RegistrationInvite`,
`InviteRedemption`, `AccountSettlement`), the replay store, the admin
tables (an audit names who acted then), and tables that name no user
(`Channel`, `GroupClaim`, federation policy, `KnownProvider` (its
`added_by` is an admin), `TimelineEvent`). Mentions inside message text
are words a person wrote and are not rewritten.

There are no DM, contact or block tables yet (0028, 0029). When they
land, they add their steps, and the `dmId` re-derivation of §4.8.1 with
them.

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
`joinedAt` and nickname as the owner's, its membership row ends, and
`member.updated` is sent for it alone.

### What a claimed account keeps

The claimed `User` row keeps `claim_of`, the guest it was claimed from,
so §5.7 can tell a claimed account from one of its own guests.

## Consequences

- A guest whose upgrade crashed cannot sign until the sweeper finishes
  it, up to about three minutes later.
- An upgrade's record lives on two minutes after the request answers,
  for the settling pass. A second claim or merge by the same guest is
  impossible meanwhile (it no longer exists as a guest).
- An upgrade holds a per-guest lock in memory. Two nodes could run one
  upgrade at once; every step is idempotent and the record's stage moves
  by compare-and-set, so they converge.
