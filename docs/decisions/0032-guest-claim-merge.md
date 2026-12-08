# 0032: Guest claim and merge

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §4.8.1 (upgrading a guest), §4.1.1 (registration modes, for
  claim), §5.7 (*The group's owner*, `member.updated`), §10.3 (push
  bounds), §7.1 (idempotency keys, close code `4003`). Spec main.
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
  names itself, then the target's authentication. An unknown handle, an
  invalid one, an account without a password (a guest) and a wrong
  password all take login's path (the same backoff and the dummy Argon2
  verification) and answer the same `401`. The disputed-ownership `409`
  would come after it.

### Expired guests: a seam

Whether a guest past its `expiresAt` that has not yet been revoked may
claim or merge is undecided upstream. `upgrade::EXPIRED_GUESTS_MAY_UPGRADE`
answers it, through `upgrade::may_upgrade`; it is `false`, so such a guest
gets `403 forbidden`. A revoked guest cannot sign at all.

### A durable upgrade, resumed after a crash

rhypedb has no multi-object transactions, so an upgrade is a sequence of
idempotent steps recorded in a `GuestUpgrade` row (unique on the guest's
handle):

1. **Reserving** (claim only): a `User` row for the new handle with
   `pending: true` and `claim_of: <guest>`. A `@unique` create, so two
   claims of one handle cannot both win; registration treats it as taken.
2. **Redeeming** (claim on an `"invite"` provider): the invite use is
   recorded under the claimed handle.
3. **Rekeying**: every step of the registry (below), twice.
4. **Finishing**: the claimed account becomes active (taking the guest's
   profile, creation time and disabled state), or the merged guest is
   deleted; the record is deleted last.

Before any step the guest is frozen: its status becomes `upgrading`, so
it cannot sign, its keys are dropped from the verifier's cache and its
WebSocket tokens are revoked. Stages 1 and 2 can still be refused (the
handle taken by a live registration, the invite used up, the guest
disabled meanwhile): a refusal releases the reservation, unfreezes the
guest and deletes the record, in that order, so a crash part-way leaves
something a retry or the sweeper finishes. From stage 3 on an upgrade is
only ever finished.

A retry of the same request resumes it; a different request while one is
in flight gets `409`. `Upgrades::sweep_forever`, started by `main`,
resumes every record idle for more than two minutes. A frozen guest
cannot retry by itself, so after a crash the sweeper finishes for it.

The two passes cover a request that was already past its signature check
when the freeze began, and wrote one more record under the guest's name.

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
(`Channel`, `GroupClaim`, federation policy, `TimelineEvent`). Mentions
inside message text are words a person wrote and are not rewritten.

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
- **Read markers** that move are recounted against the target's
  messages, so the guest's messages are the target's own.
- **Notifications** take new positions after the target's newest, oldest
  first, and the feed is cut back to its bound.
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
- An upgrade holds a per-guest lock in memory. Two nodes could run one
  upgrade at once; every step is idempotent and the record's stage moves
  by compare-and-set, so they converge.
