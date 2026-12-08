# 0031: Guest accounts

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §4.8 (guest accounts), §5.5 (group create), §5.6
  (`POST /api/invites/{token}/guest`, `/redeem`), §5.7 (join, approval,
  role change, transfer), §10.3 (push to active accounts), §5.1.1
  (control characters in names). Spec main 682e3a1.
- **Supersedes:** the guest sections of 0019. **Amends:** 0026.

Guests are optional (§4.8), and 0019 declined them. The provider now
offers them: someone holding an invite link can take part in that one
group without registering, and an operator can see who they are.
Upgrading a guest to a full account (§4.8.1) is a separate change.

## Decisions

### Storage (`schema.rhype`, `accounts/guests.rs`)

A guest is a `User` row with `guest: true`, `guest_group` (the group it
was created for) and `guest_expires_at`. These fields are additive:
absent on every other account, so no migration is needed. It is not a
separate type because it signs, owns keys, is disabled and is shown like
any account. Only its rules differ.

- **Handle:** `guest_` plus 16 random lowercase hex digits (64 bits). No
  registration may take a `guest_` handle, so a guest create never meets
  a pending registration. A clash between two random handles is retried
  with a fresh one.
- **No password:** `password_hash` is empty, which never verifies. A
  password login for a guest takes the same dummy-hash path as an
  unknown handle, so the answer is identical.
- **Binding:** permanent. It outlives the membership (§4.8). A row with
  `guest: true` but no group recorded is unbound, and every check that
  needs the binding fails closed. An expiry that cannot be read counts as
  already passed, for the same reason.
- **`grantsGuest`** is a new `GroupInvite` field, `false` when absent.

### Lifetime (`GUEST_LIFETIME_DAYS`)

Every guest gets `expiresAt` = creation + `GUEST_LIFETIME_DAYS`
(default 30, 1 to 365). §4.8 makes an expiry optional. We always set
one, because a guest is a bearer of nothing but a device key and nobody
manages it, so it should not live forever.

A sweeper (`accounts/guest_sweep.rs`, every 5 minutes, 200 per pass)
revokes expired guests through the ordinary disable. That sets the
status to disabled, revokes the keys and closes the WebSocket
connections with `4003`. Until then an expired guest still verifies and
keeps acting as a member of the groups it is in: §4.8 says a guest past
`expiresAt` still verifies until revoked, and the provider SHOULD revoke
(lost-conn/ofscp#65). It cannot join anything again, though, and it is
not pushed to: §10.3 pushes only to active accounts, so
`User::is_current` is the push check. Revocation also deletes its push
subscriptions (§4.8, §10.3): the disable announces a revocation of all
its keys, and push drops every subscription made with them.

### Provisioning (`guest_provision.rs`)

`POST /api/invites/{token}/guest` is unsigned. Its checks run in this
order:

1. **The per-source rate limit:** the one the other unauthenticated
   account endpoints share. `429`.
2. **The body:** a JSON object, an Ed25519 key, a device name within 200
   characters and a `displayName` without control characters (§5.1.1).
   Otherwise `400`. A missing or blank name becomes "Guest".
3. **The invite:** checked as `/redeem` checks it. An unknown, revoked or
   expired token, or one whose group is gone, is `404`. A limited invite
   with no use left is `409`.
4. **`grantsGuest` false:** `403`. So is an invite whose creator no
   longer holds `manage`. This is our provider policy, which the spec
   allows (the `/guest` 403 covers "provider policy forbids") but does
   not require of other providers. It is the standing a member
   redemption needs of the creator, without the role check, which §4.8
   says does not apply to guests.
5. **The account:** its key, then its join as `guest`. The join is the
   redemption's own path: a use is taken, a slot if limited, and it runs
   in a detached task. The use is checked and taken atomically (a
   guarded update of the invite's count), so two requests racing for the
   last use get one `201` and one `409` (§5.6 "Uses"). A join that fails
   deletes the account and its key, so a refusal leaves no account, key
   or membership behind. If that delete fails, the orphan expires and the
   sweeper revokes it.

This order is the spec's (§5.6, lost-conn/ofscp#65, ofscp `main`
d0dab74): 400 for the body, then 404, then 409, then 403. The body comes
first because the route is unsigned and the token is its only secret, so
judging the body reveals nothing about the invite. The 429 depends only
on the source, never on the token.

### The guest rules on every surface (`groups/guests.rs`)

These apply only to guests this provider holds. A remote actor is
treated like any other remote actor, whatever its provider calls it
(§4.8).

- **Redeem:** a guest that is already a member gets the usual answer.
  Otherwise it joins as `guest`, whatever the invite's `role`, if the
  group is the one it is bound to and it has not expired. Any other guest
  gets `403`. The invite must still be unrevoked and its creator must
  still hold `manage` (`Admission::GuestInvite`), judged again around the
  join's write like every admission.
- **Join (and the channel-join alias):** the same test, after the
  already-a-member answer and before the join policy. A bound guest joins
  an `open` group as `guest`, or files a request in a `request` group.
- **Approve:** the same test for the requester. On `403` the request is
  kept. A guest that is already a member gets the member, as anyone does.
- **Create a group:** a guest gets `403`, before the body.
- **Role change:** step 2 of §5.7's order of checks. A guest target given
  any role but `guest` gets `403`. The test comes after the caller checks
  and before the role-existence check, so an undefined role gets this
  `403` too.
- **Transfer:** a transfer to a guest gets `403`.

So no guest ever owns a group here. The guest-owner rules of §5.7 and
§4.8.1 (a guest owner keeps the ownership until it transfers it, the
disputed ownership) cannot arise, and 0026 still gives `admin` to a
former owner.

### What shows a guest

- `UserProfile` carries `guest: true` and `expiresAt` (§4.8).
- The admin API's `AccountView` carries `guest: { groupId?, expiresAt? }`.
  The console shows a "guest" badge in the account list, and the bound
  group and expiry in the account panel.

### Not federated

This provider makes no cross-provider request on a user's behalf, so a
guest can't be used for one. The DM and contact rules that refuse guests
across providers belong to the DM and contact work (0028, 0029), which
reads the same `User::is_guest`.

## Consequences

- An expired guest keeps its memberships and records after revocation,
  as any disabled account does. Claim and merge (§4.8.1) re-key them;
  see 0032.
- Whether an expired guest that has not yet been revoked may claim or
  merge (§4.8.1) is still undecided upstream (with Joe and Seth). 0032
  puts the answer behind the seam `upgrade::EXPIRED_GUESTS_MAY_UPGRADE`
  (default: refused, 403 `forbidden`).
