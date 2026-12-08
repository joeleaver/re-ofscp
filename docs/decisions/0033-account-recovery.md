# 0033: Account recovery by mail

- **Status:** accepted
- **Date:** 2026-12-08
- **Spec:** §4.1.3 (account recovery), §4.1.4, §4.1.5, §4.2, §4.7.1,
  §7.3 (`recovery_token_invalid`), as merged by lost-conn/ofscp#71
  (spec main 9d0b766).

A user who forgot their password can now get back in through the
`recoveryEmail` they registered with. This change adds outbound mail (a
pluggable sender with one SMTP transport), the two recovery routes, an
admin-issued token for accounts or providers without mail, and the
discovery field that advertises recovery.

## Decisions

### Mail seam (`src/mail/`)

Everything the provider mails goes through one trait, `MailSender`. The
transport is chosen by configuration, not code. One transport exists:
SMTP through `lettre` over rustls (`webpki-roots`, TLS 1.2 or later), on
Tokio. No HTTPS mail-provider sender was written and no third-party
account was created; another transport would be another `MailSender` and
another `MAIL_TRANSPORT` value.

Every variable is a jkbase secret (the runtime clears the environment):

| Variable | Meaning |
| --- | --- |
| `MAIL_TRANSPORT` | `smtp`, or unset/empty for no mail |
| `MAIL_FROM` | the sender address (checked like a `recoveryEmail`) |
| `SMTP_HOST` | the relay's host name (an IP literal is refused: TLS needs a name) |
| `SMTP_PORT` | 1–65535; default 587 for STARTTLS, 465 for implicit TLS |
| `SMTP_TLS` | `starttls` (default) or `implicit`; there is no plaintext mode |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | both or neither; the password is never trimmed or shown |

SMTP only ever connects to the configured host (it is the operator's
choice, not a host named by a user, so the outbound SSRF rules of
security requirement 3 do not apply). Each SMTP command times out after
20 s and a whole send after 60 s. Errors are logged by kind only: never
the address, the body or the server's reply text.

### Without a sender

With no `MAIL_TRANSPORT`, the provider cannot deliver tokens, so it does
not advertise `recovery_endpoint`, and `POST /api/auth/recover` answers
`503 service_unavailable` with no `Retry-After` (#71 *Discovery*: a
provider that serves the route without advertising it sends none, since
waiting will not help).

### `POST /api/auth/recover`

In #71's order:

1. No `handle`, or one that fails §2.2.1 (an actor included, never
   rewritten): `400 bad_request`. Unknown fields are ignored.
2. The client's budgets: `Charge::Auth`, then `Charge::Recovery`
   (5 at once then 20 an hour per client, 10/60 per IPv6 /48;
   `accounts/limits.rs`). They depend on the client only.
3. No sender, or delivery saturated: `503`.
4. Otherwise `202 {}`.

The request does no account lookup. It puts the handle on a bounded
queue (256) drained by one worker (`recovery/delivery.rs`), which looks
the account up, applies the per-account limit, issues a token and sends
the mail. So status, headers, body and response time are the same for an
unknown handle, a guest, an account without a `recoveryEmail`, a
disabled account and a real one (#71 SHOULD: "sending mail after
responding"). A full queue is the provider's delivery being saturated as
a whole, never a fact about one account: every valid request is queued
alike, and a full queue is `503` with `Retry-After: 60`.

The per-account limit (3 at once, then 6 an hour) is applied in the
worker, and only to accounts that can recover, so made-up handles never
fill its table. A request past it sends nothing, mints nothing and
invalidates nothing (#71).

A failed send is logged by kind and that one token invalidated (not the
account's others: an admin may have issued a newer one while the send
hung); nothing is retried, so a late mail can never outlive a newer
request.

### Tokens (`recovery/tokens.rs`, `RecoveryToken` in `schema.rhype`)

- `rt_` + 256 bits from the OS CSPRNG, base64url. Only the SHA-256 is
  stored (`token_hash @unique`); lookups are by hash, then compared again
  in constant time. Tokens and addresses are never logged.
- Single use: `used` flips false → true by a guarded update (decision
  0012), so of two concurrent confirms exactly one wins.
- A new token supersedes the account's earlier unused ones (#71 SHOULD).
- Mailed tokens live 15 minutes, admin tokens 1 hour (#71: SHOULD expire
  within one hour). Expired rows are purged whenever a token is issued.
- The mail carries the token twice, as `https://{authority}/recover?token=`
  (#71 MAY) and as a code to paste, and nothing else secret. No page is
  served at `/recover` yet, so #71's `Referrer-Policy` advice has nothing
  to apply to; clients handle the link.

### `POST /api/auth/recover/confirm`

Charged to `Charge::Auth`, then in #71's order:

1. Schema (`token` empty, `newPassword` under 8 characters):
   `400 bad_request`.
2. Password rules (§4.1.4: 8 to 1024 bytes): `400 bad_request`. The
   token is not consumed.
3. Unknown, expired, used, superseded, or its account disabled, deleted
   or a guest: `400 recovery_token_invalid`, one code and one text.

The new password is hashed before the token is spent, so a saturated
hasher (`503`) leaves the token usable. Success is `204` with no
bootstrap token. Under the key-registration lock, `Accounts::reset_password`
revokes every device key (with the §4.7.1 effects: WebSocket connections
close, push subscriptions go), stores the new hash by compare-and-set on
the old one, invalidates the account's bootstrap tokens and clears its
login backoff; then the account's other recovery tokens are invalidated.

**No bootstrap token issued before the reset survives it**, including one
from a login that verified the old password just before: each bootstrap
token is bound to the password hash it was issued on, and
`POST /api/auth/device-keys` checks that binding under the same lock as
the key insert (the mechanism #71 suggests).

### Admin-issued tokens (no-mail fallback)

`POST /api/admin/accounts/{handle}/recovery-token` (operator role,
audited as `account.recovery_token` with the token's hash, never the
token) answers `201 { handle, token, link, expiresAt }`, shown once. It
refuses unknown accounts (`404`), guests and disabled accounts (`409`).
The admin hands the token to the account's owner, who redeems it at
`/recover/confirm`. Admin tokens meet every requirement #71 places on
mailed ones: same length, storage, single use, superseding, and a TTL
within the hour.

**Pending:** #71 as merged speaks only of mailed tokens and does not say
whether a provider may issue them another way; the oracle raised this on
the PR. Until the spec answers, `/recover/confirm` is served whether or
not mail is configured, behind `recovery::CONFIRM_SERVED_WITHOUT_MAIL`.
If the spec rules out-of-band tokens out, set it to `false` and remove
the admin route; confirm then answers `503` like `/recover` when there is
no mail.

### Wire types

`RecoverRequest`, `RecoverConfirmRequest`, `Authentication.recovery_endpoint`
and `ErrorCode::RecoveryTokenInvalid` come from `ofscp-core` (PR #90).

## Oracle exchange

One question went to the OFSCP oracle (no-sender behaviour, token errors,
admin tokens). Its early answers (spec PR Q117, #72: `404` without a
sender, `401` for bad tokens) were withdrawn when #72 closed as a
duplicate of #71, which this implements as merged.
