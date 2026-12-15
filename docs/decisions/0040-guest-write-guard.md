# 0040: Guest writes are guarded in their own transaction

- **Status:** accepted
- **Date:** 2026-12-14
- **Spec:** §4.8.1 (upgrading a guest).
- **Supersedes:** 0032 *Writes that land late* (the fence, its notes, the
  watch, and the settling pass) and the late-write half of 0036 *Fencing*
  (the leftover logs).
- **Builds on:** 0012 (it adopts rhypedb's write transactions), 0032 (the
  upgrade's stages and re-keying registry, which stay).

0032 re-keys a guest's rows after the guest is claimed or merged, and
then has to chase every row that lands under the guest's name later: a
request already past its signature check, a queued job, or a write whose
caller gave up and that the database applies minutes later. Nothing
bounds that last case, so 0032 noted every write naming a guest (the
fence) and ran a registry pass for every upgraded guest at growing
intervals, for good (the watch). It set aside guarding the write itself,
because before transactions no statement could refuse a `create` for the
state of another row.

rhypedb v0.3.1 and later (we pin 18824bf, which production runs) has
write transactions: `transaction { … }` commits a list of point writes as
one, all or nothing. That removes the obstacle, so this decision guards
each write instead, and deletes the machinery that chased late ones.

## The invariant

For a local guest G, **no row that the re-keying registry would move for
G commits after G's re-keying begins**. Re-keying begins when the upgrade
sets G's status to `rekeying` (stage 4 of 0032), after the freeze
(`upgrading`), which only stops G signing and can still be undone. The rows the registry moves
for G are those that store G in an actor field (`upgrade/actor_fields.rs`)
and those keyed by the `dmId` of a conversation with G (0036).

So every row the registry must move is committed before re-keying
begins, and the registry's single pass, which starts after that write
returns, reads all of them. Once that pass has run, nothing names G, and nothing ever
will again. No later pass, note or schedule is needed.

## Why it holds

Every write that stores a local guest G, or writes into a conversation
with one, is sent as a transaction whose first statement is G's guard:

```
transaction {
    User.get(<G's id>).filter(.guest == true && .status != "rekeying").update({ guest: true });
    <the write>;
}
```

- **The guard holds while G is a guest not being re-keyed.** Re-keying
  begins with a compare-and-set of G's `User` row from `upgrading` to
  `rekeying` (`accounts/upgrades.rs`). A row deleted (a finished upgrade)
  fails the guard too.
- **The guard and that write touch the same object, so their commits are
  ordered.** rhypedb gives snapshot isolation with write-write conflict
  detection, and a guard's reads are pinned into the commit's conflict
  set (`rhypedb-engine` `database/txn.rs`, `guarded.rs`). If
  `rekeying` commits between the transaction's snapshot and its commit,
  the commit fails and the whole transaction is staged again from a fresh
  snapshot, where the guard finds G re-keying and aborts it. If the
  transaction commits first, its rows are in every snapshot taken after
  `rekeying` commits, and the registry's reads come after it returns.
- **All or nothing.** A guard that refuses aborts the transaction: the
  write is not applied, in part or at all.
- **However late it lands, a write is judged when it commits.** A write
  whose caller gave up (`db::QUERY_TIMEOUT`, a broken connection, a dead
  process) and that the database applies minutes later meets G as it is
  then: re-keying or gone, it is refused. That is the case the watch existed
  for, and it no longer needs a bound.

The guard writes `guest: true` on a row that already holds it: a guest's
row always does until the upgrade finishes, and nothing else writes the
field. So it changes no value, needs no schema change and no migration,
and nothing reads it for anything else. Nothing subscribes to `User`
changes. A transaction's statements must be writes (`create`, or `get`
with an `update`, `delete`, `link` or `unlink`), and only a guarded
`link`/`unlink` pins a row without writing it; `User` has no relation to
unlink, so a pin would need one added for the purpose.

### Why two statuses

The guard refuses only from `rekeying` on, not from the freeze, for the
upgrades' own sake. A re-keying step writes rows naming other users, and
those may be guests too (a block, a contact, a conversation between two
guests). Were a frozen guest's rows refused, two guests with a row in
common, frozen at once, would each refuse the other's step for good. With
the guard at `rekeying`, a step may write rows naming a guest that is
frozen but not yet re-keying (its own pass comes later and reads them),
and the only refusal one upgrade can meet from another is a guest
re-keying at the same moment:

- **Upgrades yield in handle order.** A step refused because another
  guest H is re-keying ends its run as contended. If H's handle sorts
  after its own guest's, it is retried after a short pause; if before, the
  upgrade first steps its guest back from `rekeying` to `upgrading` (a
  compare-and-set), so H's steps can write rows naming it, and it resumes
  later, from a full pass again. Of any set of upgrades blocking one
  another, the one with the smallest handle never steps back, so it
  finishes.
- Stepping back is safe: rows written while the guest is only frozen are
  read by its next pass, and a frozen guest still cannot sign.
- `rekeying` refuses what `upgrading` refuses: signing, logging in, and
  a disable (the admin API's `409`, the sweeper's skip).

## Which writes are guarded

- **Every write that stores a local guest** in an actor field. Writes
  already declare the actors they store (`Ql::actor`, `Ql::names`), and
  debug builds already check that every guest stored in an actor field is
  declared (`db::declared::check`). The check is now exact both ways: a
  guest declared but not stored also panics, because a declaration now
  guards the write, and a needless guard would refuse it while the guest
  is frozen (the upgrade's own steps among them).
- **Every write into a conversation with a local guest** (0036): messages,
  reactions, tallies, the log's positions, read markers, under the
  conversation's `dmId`. A `dmId` is a one-way hash, so no check can find
  the guest in the text; the DM layer, which resolves both participants
  before writing, declares the local guest with `Ql::guarded_on`, which
  guards a write without saying it stores the guest.
- **Not writes that only select a guest's rows.** An update or delete
  that names the guest only in its filter (a read marker moved forward, a
  tally, presence, a prune) stores no name: before the pass it changes a
  row the pass then moves, and after the pass it matches nothing. Neither
  leaves a row under the guest's name. Where such an update falls back to
  a create (presence, settings), the create stores the guest and is
  guarded.
- **Only local guests.** A remote actor is never a local guest, whatever
  its handle (security requirement 1); a local account that is not a guest
  is never frozen. A guest with no row and no tombstone (never made) is
  written without a guard (*Residual cases*).
- **Point writes only.** A transaction takes only point writes. A write
  that stores a guest is a `create`, a `get(id)` write, or an update of the
  one object a `@unique` field selects, built with `Ql::update_one`: the
  database reads its id, then sends `T.get(id).filter(<same filter>)
  .update(…)` after the guard. An object that no longer matches is not
  written, as the filtered update would skip it.

The guest's `User` id is cached by handle (bounded). Ids are never reused,
and a stale id fails the guard, after which the guest is looked up again.

## What a refused write answers

`DbError::GuestUpgrading` (frozen, not finished) and
`DbError::GuestUpgraded` (finished; the guest is gone). Neither applied
anything (`db::had_no_effect`).

Both are transient to whoever sees them: **a request answers `503` with
`Retry-After`**, in every module's mapping of database errors. A retry
reads afresh and meets the state the upgrade left:

- **The guest's own requests** (its keys, messages, reactions, markers,
  follows, settings): it cannot sign once frozen, so its retry fails
  authentication. Its client signs again as the account it became.
- **Third parties naming the guest:** contacts, blocks and direct
  messages check that the named local account is active before writing,
  so the retry answers as for any account that no longer exists. A group
  transfer to the guest finds no membership row of it (moved to the
  target).
- **Privacy lists** (`PrivacySettings.allow_list` / `deny_list`) take any
  actor without a check. The profile store resolves each local guest in
  a list that has a tombstone to the account it became before writing,
  deny winning where an account would land on both lists, as the
  re-keying step does; so an owner who saves a list naming an upgraded
  guest saves its target, and an upgrade never lifts a denial.
- **Background jobs:** the notification queue, the missed-call notice,
  the numbering task, the media recount and sweep, and the last-seen write
  already log a failed write and move on. A notification refused because
  its author or owner is being re-keyed is dropped, as the queue drops any
  entry whose write failed, so one can be lost only for a message sent in
  the moments before its author's or recipient's upgrade; a tally or a usage count is recomputed by the
  next run, which reads the moved rows.
- **The upgrade's own steps:** *Why two statuses*.

## Cost

- A write that names no local guest is unchanged.
- A guarded write is one transaction of two statements instead of one
  statement, plus one indexed read of the guest's row when its id is not
  cached.
- Guarded writes naming one guest all write its `User` row, so they
  commit one at a time; rhypedb retries a conflicting transaction from a
  fresh snapshot (up to 64 times) before answering `Contended`. The most a
  provider sends at once for one guest is a notification fan-out
  (`notifications/create.rs`, 16 at a time). The step into `rekeying`
  competes with them in the same way, and is retried in the same way.

## What it deletes

- The fence and its notes: `upgrade/fence.rs`, `db/named.rs`,
  `Upgrades::fence_forever`, `Upgrades::fence_at_shutdown` and
  `shutdown::FENCE`.
- The watch: `upgrade/watch.rs`, `tombstone::claim`, `tombstone::rewatch`,
  `Upgrades::watch_unwatched`, and the tombstone's schedule.
- The settling stage: an upgrade's record is deleted when it finishes.
- The second registry pass while re-keying, which picked up writes a
  request verified before the freeze made during the first.
- The leftover-log search of 0036 (`dms::relog::leftovers`).

The tombstone (`UpgradedGuest`) stays: it names what the guest became, so
a refused write can say `GuestUpgraded`, and no new guest is ever given a
tombstoned handle.

## Schema

No field is added. `UpgradedGuest.watch_due` (indexed) and `watch_every`
are no longer written or read. Dropping a field needs rhypedb's schema
shrink, which is off by default (a deploy that drops one crash-loops on
jkbase), so they stay in `schema.rhype`, marked retired, until a deliberate
shrink.

## Moving from the fence

- **Records left settling** by the previous release are given one
  registry pass and deleted by the sweeper, as before.
- **Writes the previous release left in flight.** A write the old process
  sent unguarded and gave up on can still be applied after the new one
  starts. If it names a guest whose upgrade then finishes before it lands,
  that one row keeps the guest's name. It needs the old process to have
  abandoned a write naming that guest with the database's slots full, and
  that guest to be upgraded within the same minutes. The row is harmless:
  no one can sign as the guest, and its handle is never given out again.

## Residual cases

- **A guest not yet made.** A write naming a guest handle that has no row
  goes unguarded. A guest's handle is random and made by the provider, so
  such a write needs its writer to have guessed it, and stores only that
  writer's own choice (a privacy list, say) under a name the guest then
  leaves behind.

## Set aside

- **Keeping the fence and the watch.** They are correct, but cost a
  registry pass per upgraded guest per week for good, leave a row under
  an upgraded guest's name for up to a week when a note was lost, and are
  the largest part of the upgrade's code.
- **A `frozen` field** on `User`, set by the freeze, for the guard to
  rewrite. `status` already says it, and a new field needs a migration
  plan for rows that lack it (rhypedb's filters match no absent field).
- **Rewriting a refused write to the target.** It would skip the target's
  own rules (its follow cap, a clashing reaction), which the re-keying
  steps apply. A refused write is redone from a fresh read where it
  matters (*What a refused write answers*), and that read finds the rows
  under the target's name.
