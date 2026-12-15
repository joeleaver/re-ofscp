# 0038: The block limit on a per-account count

- **Status:** accepted
- **Date:** 2026-12-08
- **Refines:** 0030 (*Blocking*: `MAX_BLOCKS`), 0032 (*Caps*, the
  `Block` step)

## Problem

A user may hold at most `MAX_BLOCKS` (10,000) blocks. Until now a new
block wrote its `Block` row, then counted the owner's rows (up to
10,001 of them), and deleted its own row again if the count was over.

- **A refused block stood.** Between its write and its delete the row
  was a block like any other: a contact request or DM from the person it
  named was refused for it (`BlockList` is what contacts, DMs, privacy
  and notifications consult).
- **The outcome of a race at the limit was not exact.** Two blocks at
  `limit - 1` that both wrote before either counted both saw the limit
  passed and both refused themselves.
- **Every block read up to 10,001 rows.**

rhypedb has no transaction spanning two objects at the pinned commit
(write transactions arrived upstream on 2026-12-03, after it), but a
guarded write is a compare-and-set.

## Design

One `BlockCount` row per account (`owner` `@unique`, `count`, `rev`),
`src/blocks/count.rs`.

- **Block:** reserve first, with
  `BlockCount.filter(.owner == o && .rev == r && .count < limit).update({ count: c + 1, rev: new })`,
  read again and retried on a miss (16 tries); at the limit, `409`
  without writing anything. Only a reserved block writes its row. If
  the create finds the block already there (a conflict: certainly
  nothing written) the place is given back; if its outcome is unknown
  the place is kept.
- **Unblock:** the row is first marked (its `rev` set to a new
  `unb_…` value, guarded on the `rev` read), then deleted, then the
  place given back. Only one of concurrent marks of a row succeeds, so
  only one unblock gives its place back; one that meets a row someone
  else marked deletes it and gives nothing back. `delete` returns no
  rows, so without the mark two unblocks could not tell which one
  removed it.
  Under sustained contention an unblock can now answer `409`
  (contended, retry) where it was always `204` before: when its mark
  keeps missing because the block keeps changing, or when giving its
  place back keeps missing. In the second case the block is already
  gone, a retry answers `204`, and the place stays counted until the
  reconcile below (an over-count).
- **A block that meets a marked row** does not answer with it: the
  unblock is about to delete it, so the block would answer 200 and then
  not stand. A mark's `rev` carries when it was made
  (`unb_{unix seconds}_{random}`). While the mark is younger than
  `MARK_ABANDONED_SECS` (`RESUME_AFTER_SECS`, 120 s, far longer than any
  request runs) the block answers `409` (contended, retry) and touches
  nothing; the actor stays blocked, and the retry comes after the unblock.
  An older mark (or one without a time, from before marks carried one) is
  an unblock that failed or died before its delete: the block takes the
  row back with a new unmarked `rev`, guarded on the mark. That needs no
  new place, since a dead unblock never gave its place back, so it works
  at the limit, and the actor is blocked throughout. If that unblock was
  only stuck and its delete lands later, the delete misses the row (its
  guard is the old mark), but it then gives a place back that is still
  held: an under-count of one, which the reconcile corrects at the limit
  like the other operation-stuck-for-minutes cases below. The cost of
  the wait: after an unblock that failed just after its mark, the owner's
  block of that actor answers 409 for up to 120 s (the actor stays
  blocked all the while), then succeeds. A guest upgrade that meets a
  marked row deletes it whatever its age, as the unblock would have: the
  unblock is the owner's last action on it.
- **Invariant:** every write that adds or removes an owner's row runs
  after that owner's count exists, and moves the count on its safe side:
  up before a row is added, down after one is removed. A crash or a lost
  answer in between therefore leaves the count **over** the rows, which
  refuses early, never under.
- **Accounts that predate the count:** the first block, the first
  unblock that finds a block (or a merge touching the account) makes it
  from an exact count of the rows
  (`BlockStore::list_all`). No row of that owner is added or removed
  while it has no count, since every such write makes the count first,
  so the rows counted are what it must start from. The one exception is
  the guest upgrade below, which moves a guest's own rows out without
  making the guest's count; it deletes that count last, and a count made
  meanwhile counted rows that only go away, so it errs over. Concurrent makers
  race on `owner` `@unique` and the losers read the winner's. An unblock
  that finds no block writes nothing, so it returns without making the
  count: a no-op unblock never lists the owner's rows.
- **Guest upgrade** (0032): the `Block` step also covers `BlockCount`.
  The target's count is made first; each batch of the guest's own blocks
  raises it by the batch before the rows move and lowers it by those
  that did not move. A block of the guest that is dropped (its owner
  already blocks the target, or it is the target's own) is marked and
  deleted, and its owner's count lowered. A row an unblock has marked is
  deleted, never moved. The guest's count is deleted last; no write for
  the guest lands afterwards, since its guard refuses any once re-keying
  has begun (decision 0040).

## Reconcile

An over-count only matters at the limit, so that is where it is looked
for. When a reservation finds the count at the limit, it counts the rows
and notes the look on the count row (`seen_rev`, `seen_rows`,
`seen_at`) without changing `rev`. If a later refused reservation, at
least `GRACE_SECS` (600) after that look, finds the count still at the
same `rev` and the rows still the same number, nothing was in flight
for a whole grace, so the count is set to the rows (a compare-and-set on
`rev`) and the reservation tried again. Any change of the count clears
the look. While nothing changes, an account at the limit reads its rows
at most once per grace.

## Windows that remain

- **An operation stalled for longer than the grace.** A block that has
  reserved but not yet written its row, or an unblock that has deleted
  its row but not yet given its place back, is indistinguishable from a
  leak. If it stalls past 600 seconds while two refused attempts look a
  grace apart, the count is corrected without it, and when it finishes
  the count is one **under** the rows: the account can hold one block
  past the limit. Each query gives up after 10 seconds and the server
  applies a late one within `RESUME_AFTER_SECS` (120), so this needs an
  operation alive but stuck for far longer than any request runs. The
  next reconcile at the limit corrects it.
- **A leaked place refuses for up to a grace.** After a crash between
  reserve and write, or between delete and give-back, or an unblock that
  crashed after its mark, an account at the limit is refused one block
  it has room for until two refused attempts a grace apart correct it.
- **An under-count below the limit is found only at the limit.** The
  reconcile corrects either way, but runs only there.
- **Rows written by a binary from before this change**, while this one
  runs, are not counted. A deploy replaces the process, so none should
  exist after it.

A write transaction (rhypedb, after a deliberate bump) could reserve and
write in one step and close the first two windows; this design does not
depend on one.
