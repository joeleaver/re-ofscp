# 0026: Owner rules, pointer signals, and each caller's share of group work

- **Status:** accepted.
- **Date:** 2026-12-02
- **Spec:** `~/dev/ofscp` main b5b2e33. §5.7 (*The group's owner*, the
  role change, *My groups*), §4.8 (guests), §7.3 (`too_many_requests`).
  The rules are lost-conn/ofscp#56 (Q78–Q80), lost-conn/ofscp#57 (Q81,
  Q84, Q91, Q92) and lost-conn/ofscp#59 (Q97), all merged.
- **Builds on:** 0014 (groups, the owner as `Group.owner`), 0019
  (invites), 0020 (membership, the join and edit permits)

## Context

The third conformance batch asked whether re-ofscp meets four rules about
owners and membership pointers, and named two gaps of our own: one actor
could take every join permit, and no test pinned that a member's
redemption spends no use of an invite.

## Decisions

### Extra owners and disputed ownership (Q97, Q81)

§5.7 makes a provider demote every member other than the user in the
group's `owner` field who holds role `owner`: to `guest` when its records
show that member to be, or to have been, its own guest account, and to
`admin` otherwise (Q97). It also says who the owner is when the user in
the `owner` field does not hold role `owner` (Q81: a guest who lost the
role cannot be identified as the owner), and that the ownership is
*disputed* when that cannot be told or nobody holds the role.

Here these states cannot arise, so there is nothing to demote or settle:

- **The owner is the `owner` field and nothing else.** `Standing::Owner`
  is derived from `Group.owner`; that user always holds role `owner` and
  is always a member (0020, default 1). So "the user in the `owner` field
  does not hold role `owner`" and "nobody holds role `owner`" never hold,
  and the ownership is never disputed.
- **No membership row holds `owner`.** Every write of a `Membership` is in
  `groups/`, and none writes that role: an invite for `owner` is refused
  at creation (since 51016d6, the first invite release), a role change to
  `owner` is a transfer (which moves the field, not a row's role), and a
  join or approval gives `member`. A row that claimed it anyway would hold
  no permission (`access.rs`, `a_membership_claiming_the_owner_role_holds_nothing`).
  So there are no extra owners.
- **No guest account ever holds role `owner`** (amended by 0031, which
  adds guest accounts): a guest cannot create a group, a transfer to a
  guest is refused, and no role change gives a guest a role other than
  `guest`. Nor has this provider held guests from before that rule. So
  Q97's classification still gives `admin` to everyone. That is
  the role the former owner already takes in a transfer
  (`transfer.rs`, `former_owner_role`), which now cites Q97.

If another way to give a membership the role `owner`, or a guest
ownership, is ever added, this decision must be revisited: the demotion
and the disputed-ownership refusals of §5.7 would then apply.

### Pointer removal signals (Q91, Q92)

Q91 and Q92 are rules for *clients*: drop a group pointer on `404`
`not_found` to the group `GET` or to one's own leave, or on `403`
`forbidden` from a provider known to send `federation_denied`; keep it on
anything else. This server records pointers but never checks or drops one
(§5.7: it MUST NOT contact the group's provider). What it owes as the
*group's* provider is answers a client may read so:

- A missing group, and the leave of a non-member, are `404` `not_found`
  (`Problem::not_found`).
- A `403` `forbidden` to a signed `GET /api/groups/{groupId}` means only
  that the caller may not read the group: every federation-policy refusal
  is `403` `federation_denied` (Q84, joeleaver/re-ofscp#63), so a client
  may read `forbidden` from this provider as a removal.

The pointer `PUT` already follows Q78–Q80 (0018): the `400`s first, then
the federation `403`, a hosted group answered from its membership, the cap
last and only for a new pointer.

### Each caller's share of the join and edit permits

At most `MAX_JOINS_AT_ONCE` (256) joins and redemptions, and
`MAX_EDITS_AT_ONCE` (256) other group changes, run at a time (0020). Their
tasks outlive the request, so one actor who signs joins as fast as it can
and drops each connection could hold all 256 and leave everyone else
`503`. Any member, local or remote, could do the same to the edit pool
with nickname changes. So each pool is now shared out (`groups/shares.rs`):

- **Per actor:** at most 16 of each kind running at once, a sixteenth of
  the pool (`MAX_JOINS_PER_ACTOR`, `MAX_EDITS_PER_ACTOR`). A person's
  client usually joins or edits one thing at a time; 16 leaves room for
  several devices, a client catching up on many groups, or a burst of
  settings applied at once (the race tests send 16 edits by one owner
  together, and must keep doing so to test the revision claims). The key is the canonical actor
  `(handle, domain)`, never the handle alone (security requirement 1).
- **Per remote provider:** the actors of one other provider together hold
  at most a quarter of each pool (64). A provider can mint actors at
  will, so a per-actor cap alone would not stop it. Local actors are
  this provider's own accounts and have no provider cap, only their own.
- **Who is charged.** The caller: the joiner for a join or redemption,
  the approver for an approval (the requester is not calling), the actor
  for every other change. The provider's own changes (the `add_member`,
  `set_role` and `remove_member` seams) are charged to no one.
- **Over a share** the work is refused before it takes a permit or reads
  anything: `429` `too_many_requests` with `Retry-After: 1`. The caller is
  over its own limit, so not `503`, which stays for a full pool (the
  provider is busy). A redemption and the join within it count once, as
  for the pool.

The per-key counter is the one outbound requests already used per target
(0006), moved to `crate::inflight` and shared.

**What the shares leave open.** They stop one actor and one provider, not
a coalition: the actors of four remote providers (64 each), or sixteen
local accounts (16 each) on a provider with open registration, can still
fill a pool, and then everyone else's joins (or changes, moderation
included) get `503` until theirs end. Each such task is short (it ends
within the write deadlines of 0020), and the federation policy (0008)
and registration settings (0004) are the operator's tools against a
sustained flood. A finer fair-share scheme (reserving permits for
callers holding none) would close it and is not built.

### How often each caller may change groups (*Rates*)

The shares bound how many changes a caller has *running*, not how many it
*makes*: changes that finish quickly can follow each other without end,
and each one is a write and a broadcast to the group's subscribers (on a
failed access read, a `1013` close of each of them, 0020). So every group
change a caller starts (group and channel edits, role, nickname and
member changes, kicks, leaving, deletions, group creation, and invites
created or revoked) also takes a token from a bucket, as DM writes do
(0036) (`groups/edit_rate.rs`):

- **Per actor:** 30 at once, refilled at 60 a minute. A moderator clearing
  a raid by hand stays well inside it; a script flooding edits does not.
- **Per remote provider:** 300 at once, 600 a minute, for its actors
  together, since a provider can mint actors at will. Local actors have
  no provider bucket.
- **Order:** the token is taken after the permit and the share, so a
  change refused `503` (full pool) or `429` for its share costs no token,
  and one refused its token returns its permit unused, having read and
  written nothing. A remote actor refused by its own bucket gives its
  provider's token back. Invites are created and revoked without a permit
  (each is one write to the group's invites, not a membership change), so
  they take their token first, before anything is read.
- **Invites share the bucket.** Creating or revoking one is a manager's
  write to the group like any other change, by the same callers, so it
  is counted with them rather than under a sibling limit: one number to
  tune, and a caller cannot double its writes by alternating kinds.
- **Answer:** `429` `too_many_requests`, with the bucket's own
  `Retry-After`.
- **Not counted:** joins and redemptions, which have their own pool and
  shares; a manager's approval or denial of a join request, which spends
  one pending request, itself bounded per group and made by a join; and
  the provider's own changes (the seams).

Limits that a group holds (`MAX_CHANNELS_PER_GROUP`, `MAX_GROUPS_PER_OWNER`
and the rest) are still reached, only over minutes rather than at once.
The rates are `EditRates`, set through `AppStateBuilder::group_edit_rates`
(the defaults above in production). Tests whose subject is another limit
or a race of many edits loosen them (`env_without_edit_rate`);
`tests/groups_edit_rate.rs` holds the defaults to account.

### A member's redemption spends no use

Someone who already belongs (the owner included) is answered with their
role and takes no slot (0019). A test now pins that the slot stays free:
members redeem a single-use invite several times, then a newcomer still
joins with it, and the count is one (`a_members_redemption_leaves_the_slot_for_a_newcomer`).
The concurrent case (one actor redeeming twice at once) was already
covered (`one_actor_redeeming_twice_at_once_uses_one_slot`).
