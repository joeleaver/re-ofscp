# 0035: The web sign-up and recovery pages

- **Status:** accepted
- **Date:** 2026-12-08
- **Spec:** §4.1.1 *Account invites* (the `https://{authority}/register?invite={token}`
  link, and the page a provider MAY serve there), §4.1.3 (the matching
  `https://{authority}/recover?token={token}` page).
- **Amends:** 0004 (*Not here yet* listed the page as unserved), 0033 (the
  recovery page now exists).

Account invites are already shared as `https://{DOMAIN}/register?invite={token}`
(`accounts::invites`, shown in the admin console). Until now that URL
answered `404`, so an invite was only useful to someone who already had an
OFSCP client and knew to paste the token into it. The page makes the link
work in any browser.

## What is served

- `GET /register` (`src/web/register.rs`): one HTML document, rendered by
  the server for the configured registration mode.
  - **`closed`:** says sign-ups are closed and that the administrators
    create accounts. No form.
  - **`invite`:** handle, password (typed twice), optional recovery email,
    and an invite-code field. The script fills the code from `?invite=` and
    then hides the field behind a "using the invite from your link" note.
    It shows the field again if the provider answers `invite_required`, or
    if the code fails validation.
  - **`open`**, and any mode this version doesn't know (§4.1.1 has clients
    treat those as open): the same form without the invite field. An open
    provider ignores invite tokens, so the page sends none.
- `GET /recover` (`src/web/recover.rs`): the recovery page; see *The
  recovery page* below.
- `GET /web/pages.css`, `/web/common.js`, `/web/register.js`,
  `/web/recover.js`: the pages' only resources, embedded in the binary
  (`include_str!`).
- `POST /register` and `POST /recover` answer `405`. The form's `action` points there only so
  that a browser with scripts off posts the password to us rather than
  putting it in a URL. The submit button is also disabled until the script
  runs, and a `<noscript>` note says the page needs JavaScript.

These are served on `DOMAIN` only. The host split (0029) keeps them off
the console and attachment hosts.

## The page's behaviour

- **The authority comes first.** The page header names the provider
  authority, above any field, with a line asking the user to check it
  before typing a password (§4.1.1: a forged link is a ready-made phishing
  page). The handle hint shows the full address as it is typed
  (`carol@{authority}`).
- **The request is the API's own.** The script posts
  `{handle, password, recoveryEmail?, inviteToken?}` to
  `POST /api/auth/register`, exactly as a client would. It sends no
  cookies (`credentials: "omit"`) and no referrer.
- **The bootstrap token is thrown away.** A `201` carries a bootstrap token
  (§4.2), which is only good for registering a device key in the next five
  minutes. A web page has no device key to register, so the script never
  reads the response body. It shows "Your account exists", the address,
  and how to sign in from an OFSCP client (provider, handle, the password
  just chosen). The client logs in and gets a bootstrap token of its own.
  The unused one expires.
- **Errors in plain words.** The script maps problem details (§2.6) by
  `errorCode`: `registration_closed`, `invite_required` (including the
  §4.1.1 hint to sign in if the invite was already used for this account),
  `conflict` (handle taken), `too_many_requests` (with `Retry-After`), and
  `bad_request` (the provider's `detail`, shown as text). Anything else
  gets a generic message with the problem's title. Network failures say so.
- **No display name.** The brief asked for one, but registration takes
  none (`auth-registration-request.json`). Setting it needs a signed
  `PATCH /api/me/profile`, so it needs a device key, and that belongs to
  the user's client. The success message tells the user to sign in there.

## Headers

Every page and asset response carries (`web::secure`):

- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
  Nothing else is needed: no images, fonts or frames, and the only fetch
  is to our own `/api/auth/register` or `/api/auth/recover/confirm`. `frame-ancestors 'none'` stops
  clickjacking. `base-uri 'none'` and `form-action 'self'` stop an injected
  tag from redirecting the form or the scripts.
- `Referrer-Policy: no-referrer` (§4.1.1 SHOULD). The page also sets
  `<meta name="referrer" content="no-referrer">`, and its fetch sets
  `referrerPolicy: "no-referrer"`.
- `X-Content-Type-Options: nosniff`.
- `Cache-Control: no-store` on the HTML. The assets are `no-cache`, so a
  browser revalidates them on each use and a deploy never pairs a new page
  with an old script. Each carries a strong `ETag` of its bytes, so an
  unchanged file revalidates with `304 Not Modified` and no body.
- These headers are on every answer from these routes, the `405` to the
  form's no-script POST included: each route has its own 405 fallback
  inside the layer, since the app router's fills in only outside it.

The password's bounds are given to the script as `data-min-bytes` and
`data-max-bytes`, and the script checks the UTF-8 length, since the provider
counts bytes (`MIN_PASSWORD_LEN`, `MAX_PASSWORD_LEN`). The inputs carry no
`minlength`/`maxlength`: those count UTF-16 code units, so they would turn
away a short non-ASCII password that the provider accepts.

There is no inline script, no inline style and no event-handler attribute.
The page passes the authority and mode to its script through `data-`
attributes.

## Tokens stay out of logs and URLs

- The server never reads the query string. The HTML doesn't echo the token.
  The script reads `?invite=` (or `?token=`) and then calls
  `history.replaceState` to drop the query from the address bar and the
  history entry.
- The request log records the path only (`router.rs`, `crate::logpath`).
  `tests/web_pages.rs::the_invite_token_in_the_link_reaches_no_log`
  captures every log level while the link is fetched and the registration
  posted, and checks that the token does not appear.
  `tests/web_recover.rs` does the same for a mailed and an admin-issued
  recovery token, through a refused password, the reset, and a second,
  refused confirm. The tests fail if the log records the URI.

## Why plain HTML and JavaScript, not rinch

The admin console is a rinch/wasm app (`admin-web`). The sign-up page is
deliberately not:

- It must work without the console bundle. The console is served from its
  own host when `ADMIN_BASE_URL` names one (0029), and it is an operator
  tool. Someone holding an invite link has no business loading it.
- It must stay tiny. The page plus its files is a few kilobytes, which
  loads at once on a phone. A wasm bundle is hundreds of kilobytes for one
  form.
- A strict CSP is easy with no inline code. A wasm app needs
  `'wasm-unsafe-eval'`, and a page that handles passwords shouldn't have it.
- It's served by the provider binary itself, so it can never drift from
  the registration mode it reports in discovery.

## Adding pages

`web::Page` renders the common frame (document, stylesheet, authority
header, scripts). `web::ASSETS` lists the static files, and `web::router`
routes them under `secure`. A new page needs a renderer, its script under
`src/web/assets/`, one `ASSETS` entry and one route. `common.js` already
has the shared parts: taking a token from the query, posting JSON without
credentials or referrer, mapping problems to plain words, and showing an
alert.

## The recovery page

§4.1.3 lets a provider serve the confirm step at
`https://{authority}/recover?token={token}`, with the same advice as the
invite link. `GET /recover` is a second page on the same frame, so it
shows the authority first and carries the same headers.

- **Fields:** a recovery code, and the new password typed twice. The
  script fills the code from `?token=` and hides the field behind a
  "using the recovery code from your link" note; without one, the field
  is there to paste the code into. It shows the field again if the code
  fails validation or the provider answers `recovery_token_invalid`.
- **The request is the API's own:** `{token, newPassword}` to
  `POST /api/auth/recover/confirm`, with no cookies and no referrer.
- **On `204`** it says the password is changed, that every device signed
  in to the account was signed out (§4.1.3 revokes every device key), and
  to sign in again from the OFSCP client on each device.
- **Errors in plain words:** `recovery_token_invalid` says the code may
  have expired, been used, or been replaced by a newer request, and where
  to get a new one (below). A refused password is `400 bad_request`, which
  keeps the token (§4.1.3), and shows the provider's `detail`. Rate limits,
  network failures and the rest are `common.js`'s shared wording.

**Served with or without recovery mail.** The page is the confirm step,
and `POST /api/auth/recover/confirm` is mounted whether or not a mail
transport is configured, because admin-issued tokens (0033 *Admin-issued
resets*) are spent there, and on a provider without mail they are the only
kind. Answering `404` there would leave an admin's user with no browser
path to the endpoint the provider does serve. So `/recover` is always
routed, like the confirm endpoint, rather than only when
`state.recovery.enabled()` (which says whether mail can be sent, and is
what discovery's `recovery_endpoint` follows). What `enabled()` changes is
the advice, passed to the script as `data-source`: with mail, the code
comes from the recovery mail or an administrator, and a dead one is
replaced by requesting a new mail from a client; without mail, it comes
from an administrator, who is asked for a new one. The page has no
request form of its own: requesting a mail is a client's job.

The recovery mail is unchanged: it still carries the bare token on a line
of its own (0033 *Transports*), which can be pasted into the page.
