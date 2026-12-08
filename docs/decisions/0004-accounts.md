# 0004: Accounts, login, bootstrap tokens and device keys

- **Status:** accepted.
- **Date:** 2026-11-23
- **Spec:** §2.2.1, §4.1–§4.7; registration modes and account invites from
  lost-conn/ofscp#18 (merged)

## Decisions

### Who can create accounts (Joe, 2026-11-23)

**Admins and invitations by default.** Open self-registration is an
operator's opt-in (`REGISTRATION=open`, added 2026-12-07 as one of the
spec's optional modes); the default stays `invite`.

- **Mode:** `REGISTRATION` is `invite` (the default), `open` or `closed`,
  spelled exactly so; anything else is refused at startup. Discovery
  advertises it as `authentication.registration` (§3.1), with the
  registration endpoint in every mode but `closed`.
- **Open mode:** `POST /api/auth/register` needs no invite and ignores an
  `inviteToken` if one is sent, a handle-pinned one included: the token
  is neither looked up nor redeemed, so an invite stays usable for when
  the provider goes back to `invite`. The checks are the handle and
  password rules (`400`), then a taken handle (`409`), then the account
  is created active in one `@unique` write, so of two registrations for
  one handle exactly one wins. Because an account is made on demand, open
  registrations are also charged to the creation budgets of "Abuse
  resistance".
- **Admins** create accounts directly through `Accounts::create_account`,
  which the admin API calls, with admin authentication and an audit log
  (0005).
- **Invites** (§4.1.1): `Accounts::create_invite` issues `ai_` + 256 random
  bits, valid 7 days by default (at most 30), optionally pinned to a handle,
  shared as `https://{DOMAIN}/register?invite={token}`. Only the token's
  SHA-256 is stored (`RegistrationInvite`), and tokens are never logged. A
  pinned handle must be a valid registration handle and not already taken
  when the invite is issued. Request logs record the path only, never the
  query string.
- **`POST /api/auth/register`** checks, in the spec's order:
  1. Closed mode → `403 registration_closed`, invite or not.
  2. No invite, or one that is unknown, expired, used, or pinned to another
     handle → `403 invite_required`. The body is identical in every case.
  3. Invalid handle or password → `400`. Handle taken → `409`.
  4. Hash, then hold the handle, redeem the invite, and activate
     (decision 0012). The account is created first as a pending row
     (invisible to login, keys, profiles; `pending` in the admin lists), so
     a registration that loses the handle (`409`) leaves its invite
     untouched. The redemption is a `@unique` `InviteRedemption` row naming
     the handle, never undone (a conditional update on `used == false`
     alone is not atomic in rhypedb). Of any number of registrations with
     one invite, in any number of processes, at most one account results.
     A registration that fails after redeeming leaves the invite spent on
     its handle: a retry for that handle finishes it (at once with the same
     password; with another once its pending row is stale), any other
     handle gets `403 invite_required`.
  5. `201` with a bootstrap token.
- **Display name:** starts as the handle; the registration request carries
  none.
- **`recoveryEmail`** (optional, §4.1.1) is stored on the account
  (`User.recovery_email`) in every mode, for the password recovery that
  will use it (see "Not here yet"). It is never served by any OFSCP
  route. Validation is deliberately plain, not RFC 5322: at most 254
  octets, exactly one `@`, a dot-atom local part of at most 64 octets,
  and an ASCII host name of at least two labels (each 1–63 letters,
  digits or hyphens, not starting or ending with one; at most 253 in
  all). Anything else is `400 invalid_request`. Quoted local parts,
  address literals and Unicode host names are refused; it is stored
  exactly as sent.

### Passwords (§4.1.4)

- **Hashing:** Argon2id with 64 MiB memory, 3 passes and 4 lanes, and a
  16-byte random salt, stored as a PHC string.
- **Length:** 8 to 1 024 bytes. The upper bound limits how much hashing work
  an attacker can request.
- **Throttling:** hashes run on the blocking pool behind a semaphore, at most
  4 at once (each holds 64 MiB), so a burst queues instead of exhausting
  memory.
- **No timing leak:** an unknown or impossible handle is verified against a
  dummy hash and gets byte-identical `401` bodies, so neither the response
  nor its timing reveals whether an account exists (§4.1.2).
- **Test builds:** `[profile.dev.package.argon2]` builds the hashing crates
  optimized, so tests use the real parameters at a tolerable speed.

### Abuse resistance (§4.1.5)

- **Per source address:** a token bucket of 10 at once, then 20 per minute,
  on registration, login and device-key registration.
- **Per IPv6 /48:** the same requests also take a token from the /48 their
  /64 sits in: 20 at once, then 60 per minute. One subscriber usually holds
  a /48, which is 65 536 /64s, each a fresh per-source budget; without it
  one site could spend millions of Argon2id hashes a minute and fill the
  per-source table (100 000 keys, fail closed) so that every new source
  got `429`.
- **Open-registration creation budgets** (`REGISTRATION=open` only, where
  each request can make a permanent account): per source 3 at once, then
  10 per hour; per IPv6 /48 5 at once, then 20 per hour; and provider-wide
  50 at once, then 300 per hour, whatever the sources. The provider-wide
  cap bounds handle squatting and the account table's growth from any
  number of addresses; its price is that a flood can hold up genuine
  sign-ups for a while (`429` with `Retry-After`), in which case the
  operator can switch to `invite`. In invite mode each account needs an
  admin-issued invite, so these budgets don't apply.
  - **IPv4 has no network grouping.** An IPv4 address is its own client
    with nothing above it, since no prefix length reliably marks one
    subscriber. So an attacker holding many IPv4 addresses gets fresh
    per-source budgets from each, and only the provider-wide cap holds
    them back.
  - **Only requests that can succeed are charged.** The creation budgets
    are charged after the per-source request budgets and after every check
    that needs no state (handle grammar, password length, recovery
    address), so a malformed or invalid request never spends them. A
    request that fails after the charge, for a taken handle, a `503` or a
    server error, is refunded: a token goes back to every creation budget
    it was charged to, under the same lock as the charge, and never lifts
    a budget past its burst. Without this, a few dozen addresses sending
    junk could keep the provider-wide budget empty and refuse open
    registration to everyone without making a single account. The
    per-source request budgets are never refunded: they meter attempts,
    not accounts. A charge is kept once the account exists, even if
    issuing its bootstrap token then fails.
  - **Known gaps, accepted:** a request the client abandons mid-flight
    (it disconnects during the password hash) is dropped before it can be
    refunded, so its tokens stay spent though no account was made. A
    refund guard on drop would wrongly refund a cancel that lands just
    after the account is stored, and draining the budget this way costs an
    attacker as many addresses as filling it with real accounts. In the
    other direction, a server error reported after the store did commit
    is refunded, letting through at most one uncounted account per such
    error, which an attacker cannot trigger.
- **All or nothing:** a request takes a token from every budget it needs or
  from none (all are peeked, then taken, under one lock,
  `accounts/limits.rs`). A refusal therefore spends nothing elsewhere and
  adds no key to a table that refused it. Every access to these budgets
  holds that lock, so a take cannot fail once its peek succeeded.
- **Choosing the address:** it comes from the **last** entry of
  `CLIENT_IP_HEADER` (the one the trusted proxy appended) when that's
  configured, otherwise the TCP peer. IPv6 addresses are grouped by /64, so
  one subscriber can't mint fresh keys from its own prefix. `ip:port` forms
  are accepted. If the header is missing, or isn't an address, that's logged
  as an error: a missing header falls back to the TCP peer, and an
  unparsable one is used as the key verbatim, rather than putting every
  client in one bucket. Set the header only when every request passes
  through that proxy.
  - **Check on the first deploy:** what jkbase's proxy sends.
- **Per handle:** a login attempt for a valid handle is admitted only while
  the handle isn't locked. It counts as a failure *before* the password is
  checked, and a success clears the count. So concurrent guesses can't all
  get in ahead of the first recorded failure.
  - **The lock:** the 5th admitted attempt also sets a 60 s lock, which
    applies if that attempt fails. Each later admitted attempt doubles it,
    up to 1 h.
  - **Refusals:** refused attempts never extend a lock. Once a lock lapses,
    exactly one attempt is let through again.
  - **During a lockout:** even the right password gets `429`, without any
    hashing.
  - **Faults don't count:** if the database fails, or hashing is saturated,
    before the password is checked, the attempt is refunded.
  - **Invalid handles aren't tracked:** they can't exist, and tracking them
    would let anyone fill the table.
  - **Trade-off:** anyone can keep an account locked by guessing once per
    lapse, for up to an hour at a time. The spec suggests this behaviour,
    and it's the usual trade against online guessing.
- **Bounded memory:** both trackers are bounded, and they fail closed when
  full.
- **Bounded hashing queue:** a request waits at most 5 s for a hashing slot,
  then gets `503` with `Retry-After`, so a flood can't queue without limit.
- **Body limit:** the three unauthenticated auth endpoints accept at most
  16 KiB (`413` beyond).

### Bootstrap tokens (§4.2)

- **Format:** `bt_` + 256 random bits, base64url. A token is valid for 300 s,
  bound to its handle, accepted only by `POST /api/auth/device-keys`, and
  presented as `Authorization: Bearer`.
- **Kept in memory, by SHA-256:** a restart forgets them and the user logs in
  again. Persisting them would add risk for no gain.
- **Consumed only by a successful registration:** a request rejected for a
  bad key, algorithm or name leaves the token usable, as §4.2 requires.
- **Ordering:** registration is serialized. The steps are re-check token,
  insert key, consume token. If consuming fails because the account was
  disabled meanwhile, the inserted key is revoked.

### Device keys (§4.3, §4.7)

- **Ids and payload:** `dk_` + 128 random bits. The public key must decode
  to a valid Ed25519 point. `algorithm` may be omitted, otherwise it must be
  `"Ed25519"`. `device_name` is limited to 200 characters.
- **Cap:** at most 20 active keys per account; one more gets `409 conflict`.
  Registration is serialized, so the cap is exact.
- **Revocation:** one conditional update. The key leaves the keys endpoint
  at once, the in-process key cache is cleared, and a `Revocation` is
  broadcast so the WebSocket layer can close sessions with `4003` (§4.7.1).
- **Keys endpoint:** `GET /.well-known/ofscp/users/{handle}/keys` serves
  `cache_until` about 5 min ahead, plus a matching `Cache-Control:
  public, max-age` header, and a strong `ETag` over the exact body. A
  request whose `If-None-Match` matches it (weak comparison, or `*`) gets
  `304 Not Modified` with the same `ETag` and `Cache-Control`, as the
  discovery document does (decision 0007; one helper, `etag.rs`).
  `cache_until` is rounded down to a 60 s step before the 5 min are
  added, so it lies 241–300 s ahead and the body, and with it the ETag,
  changes once a minute rather than every second; a revalidation inside
  the same minute is a `304`. `max-age` counts down to that same
  `cache_until`. CORS already exposes `ETag` (decision 0007).
  A valid handle without an active account (unknown or disabled) gets `200`
  with no keys, the same as Forumall, so this public endpoint can't be used
  to enumerate accounts. An invalid handle gets `404`.
- **Local-account endpoints:** list and revoke refuse remote actors with
  `403` (security requirement 1). A provider signature is `401`, as on
  every route (0021).
- **No relation field in the schema:** keys are stored by `handle`. At the
  pinned commit, rhypedb can't link an object inside `create`, contrary to
  its docs, and linking afterwards would be a second, non-atomic statement.

### Disabling an account

The steps run in this order:
1. Set the status to `disabled`, so logins fail and keys stop verifying.
2. Drop outstanding bootstrap tokens.
3. Clear the key cache.
4. Broadcast the revocation.
5. Revoke every key.

The status change is what takes effect, so the in-process steps run as soon
as it's stored. Only the bulk revocation can fail afterwards: if it does,
the keys stay marked active but can't verify, and running the disable again
finishes it.

A lookup that read a key just before an invalidation can't put it back in
the cache: every invalidation bumps an epoch, and a lookup caches its result
only if the epoch is unchanged.

If the key store is unreachable, verification answers `503` (retry), not
`401`.

### Key resolution

`ProviderKeys` resolves this provider's actors from the store, through a
60 s positive cache that revocation clears. A `fresh` lookup always reads the
store. Everything else goes to the remote resolver, which fetches keys under
the §8 outbound rules (docs/decisions/0006).

## Not here yet

- **Web sign-up page:** the invite link's `/register` page (served with
  `Referrer-Policy: no-referrer`) is a client concern; it isn't served yet.
- **Password recovery (§4.1.3):** it needs an email channel. It's a SHOULD,
  and it's not planned until there's one.
- **Discovery and CORS:** the discovery document (§3.1) and CORS (§3.4) are a
  separate PR.
