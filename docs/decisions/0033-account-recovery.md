# 0033: Account recovery

- **Status:** accepted
- **Date:** 2026-12-08
- **Spec:** §4.1.3 (recovery), §4.1.4 (password rules), §4.1.5 (rate
  limits), §3.1 (`provider.authentication.recovery_endpoint`), §4.8
  (guests). These follow oracle answer Q119 and lost-conn/ofscp#71 (merged
  as spec main 9d0b766).

A user who forgets their password asks the provider to mail a one-time
token to the account's `recoveryEmail`, then spends the token to set a new
password. A provider with no mail transport answers recovery requests with
`503` and no `Retry-After`. On such a provider, admins can issue a reset token from
the console instead.

## Decisions

### Wire (`accounts/recovery/routes.rs`)

- `POST /api/auth/recover` `{handle}`: `202 {}` for every syntactically
  valid handle, whether or not anything is mailed. An invalid handle is
  `400 bad_request`. The checks run in the spec's order, and none of them
  depends on the account: the handle's syntax (`400`; an actor such as
  `alice@host` included), the client's budgets (`429` with
  `Retry-After`), then the transport and the work queue (`503`). With no
  transport the `503` carries no `Retry-After`, since waiting will not
  help; a full queue is temporary and sends `Retry-After: 60`. The two
  budgets are charged together (`AuthLimits::charge_all`), so a refusal
  by one spends nothing from the other.
- `POST /api/auth/recover/confirm` `{token, newPassword}`: `204` on
  success. A body that fails the schema (an empty token, a password under
  8 characters) is `400 bad_request`. The new password is checked against the registration rules
  first, without spending the token (`400 bad_request`). An unknown,
  expired, used or superseded token, or one for an account that is no
  longer active, is `400 recovery_token_invalid`. This is an extension
  code, listed in `problem::EXTENSIONS`.
- Discovery carries `recovery_endpoint`
  (`https://{DOMAIN}/api/auth/recover`) only when a transport is
  configured and was built at startup (`discovery::Published::new`).

### Enumeration safety

The request path reads nothing about the account. It hands the handle to
a tracked task (`Recovery::request`) and answers. The task looks the
account up. It sends nothing for an unknown, guest, disabled or
address-less account, or when a silent cap is reached. Every outcome
therefore answers with the same status, the same body and the same
timing. A failing transport is invisible too: the answer has already gone.

### Tokens (`accounts/recovery/tokens.rs`, `schema.rhype` `PasswordReset`)

- `rt_` followed by 32 random bytes in base64url (256 bits). Only the
  SHA-256 is stored.
- Each account has one `PasswordReset` row (`handle @unique`). Issuing a
  token overwrites the row, so a newer token supersedes the older one.
- Mailed tokens last **30 minutes**, within the spec's SHOULD of one hour.
  Admin-issued tokens last **1 hour**, because an admin has to hand the
  token over by some other channel.
- A token is spent by one guarded update (`used == false` and unexpired),
  so it can be spent once however requests race. Confirm first *peeks*
  at the token, then hashes the password, then spends it. A busy or
  refused password therefore leaves the token usable.
- Disabling an account marks its token used.
- **One row per account means the newest request wins, whoever made it.**
  A user's own `/recover` replaces an admin-issued token, and an admin's
  issue replaces a mailed one. That is acceptable: either way the token
  that survives is one only the account's owner (via the recovery
  address) or an operator handed it to can hold, and both lead to the
  same reset. A third party can't use this to keep killing a token: a
  request past the per-account cap mints nothing and supersedes nothing
  (spec §4.1.3), so at most 3 at once and 6 an hour can replace one, and
  an admin can always issue again. Keeping one row also keeps "only the
  latest token works" a single guarded write, with no list of tokens to
  invalidate.

### What a reset does (`Recovery::confirm`, `Accounts::password_was_reset`)

The spec requires the reset to revoke all device keys and to invalidate
unused bootstrap tokens and other recovery tokens, all as one atomic
step: no bootstrap token issued before the reset may register a key
after it, including one from a login that verified the old password just
before the reset and was answered after it. The reset also announces the
revocation to live WebSockets and push, and clears the login backoff (a
MAY). It returns no bootstrap token: the user signs in again with the
new password.

rhypedb has no multi-object transactions, so the reset can't revoke the
keys and change the password in one write. Instead one write is made to
carry the whole effect, the **credential stamp**:

- `User.credential_stamp` is a random value, replaced in the same guarded
  write that stores the new password hash (`AccountStore::set_password`).
  Accounts never reset have none (read as empty).
- Every `DeviceKey` records the stamp it was registered under, and a key
  is good only while it equals the account's (`User::owns_current`).
  Key resolution for signatures, the published key list, `GET
  /api/auth/device-keys`, the per-account key cap and push delivery all go
  through `active_key`/`active_keys`, which apply that test.
- Every bootstrap token records the stamp the login read alongside the
  password hash it verified (`bootstrap::Bound`). `POST
  /api/auth/device-keys` refuses the token, as an unknown one (`401`, same
  body), unless that stamp is still the account's, and writes the token's
  stamp on the new key. So a registration that checked its token just
  before a reset and inserts its key just after writes a stale stamp:
  the key never verifies.

`confirm` runs: check the password and peek at the token; hash; spend the
token; **store the hash and a fresh stamp (the commit point)**; then, in
memory and unconditionally, drop the user's bootstrap tokens and cached
keys, announce the revocation and clear the backoff; finally mark every
key row revoked. A failure or crash at each point:

- **Before the spend:** nothing changed; the token still works.
- **After the spend, before the commit:** the token is lost and nothing
  else changed. The old password and keys stay as they were, which is
  safe; the user requests another mail. (Spending first is what makes two
  racing confirms of one token resolve to exactly one.)
- **After the commit:** the stored row alone already kills every older
  key and bootstrap token, whatever happens next. A crash also clears the
  process's memory (key cache, bootstrap tokens, connections). A failure
  marking the rows revoked is logged and the confirm still answers `204`,
  since the reset has taken effect; the rows are tidied by the next
  successful login (`AccountStore::revoke_stale_keys`), which reads the
  keys before the account so it never mistakes a post-reset key for a
  stale one.

This is the spec's suggested binding, with a random stamp standing in for
a password generation. A random value needs no read-modify-write, so two
racing resets can't produce the same stamp.

### Rate limits

- **Per client (`429`):** `Charge::Auth` on both endpoints, plus
  `Charge::Recovery` on recover: 5 at once, 20 an hour per address; 10 and
  60 per IPv6 /48. These budgets never depend on the handle.
- **Silent (`202`, nothing sent; `accounts/recovery/limits.rs`):** per
  account (3 at once, 6 an hour), per recipient address (the same, so
  several accounts can't be used to flood one mailbox), and provider-wide
  (50, 300 an hour). A capped mail is logged with the cap's name and a
  running count. The log never holds the handle, address or token.
- At most 512 requests are queued and 8 mails sent at once. Past the queue
  limit, recover answers `503` (with `Retry-After`) whatever the handle.

### Transports (`mail/`)

- `MailSender` is a trait. The two transports are SMTP (lettre with rustls
  and webpki roots, TLS required: implicit on port 465, STARTTLS
  otherwise) and Resend (`POST https://api.resend.com/emails`, bearer
  key). Each send has a 15 s timeout.
- Resend goes through the SSRF-safe outbound client, with timeouts and a
  response cap. It uses an open federation policy, because Resend is
  infrastructure, not a federation peer. A non-2xx answer is a failure
  carrying only its status. The response body is never read back.
- The SMTP host is chosen by the operator, not by a remote party, so the
  public-address rule doesn't apply to it. TLS does.
- Configuration (`mail/config.rs`, README) is checked at startup. A
  transport that is named but incomplete or invalid stops the server.
- The API key, the SMTP password and tokens are never logged, and `Debug`
  redacts them. The same goes for mail bodies and recipients, so the
  `Debug` of `Mail`, the request types and the sender types is redacted.
- The mail holds the token on a line of its own. It holds no link, because
  the provider serves no recovery page; the spec makes the link form a
  MAY.

### Guests

A guest has no password (§4.8). Its recover request gets the same `202`
and nothing is sent. Admins can't issue a reset for one (`409`).

### Admin-issued resets

`POST /api/admin/accounts/{handle}/password-reset` needs the operator
role or above. It is audited as `account.password_reset`, with the expiry
but never the token in the log. It answers `201 {handle, token,
expiresAt}` with `Cache-Control: no-store`, since the body is a secret,
and the console shows the token once, with a copy button.
An unknown account is `404`; a guest or disabled account is `409`.
Issuing supersedes any outstanding token. The user spends the token at
the standard confirm endpoint, which works whether or not mail is
configured.

### Shutdown

Mail already accepted is drained for up to 8.5 s from the signal
(`shutdown::MAIL`). Whatever is unfinished is counted in a warning.
