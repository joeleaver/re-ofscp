# 0029: Media uploads and attachments

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §5.8 *Media & Attachments* (all of it), §6.3 *Setting an avatar*,
  §3.4 *Scope* (attachment URLs), §3.1 `capabilities.limits.maxUploadBytes`,
  §7.1 *Reactions* (`image`), §8 *Outbound requests*
- **Security requirements:** 1 (uploads are local-account only), 3
  (outbound requests), 8 (remote media URLs are untrusted)
- **Replaces:** `messages::uploads::NoUploads` (decision 0017
  *Attachments*), "Avatars wait for media" (decision 0009), "Media and
  uploads (future)" (decision 0007)

## Where the bytes live: the platform's S3 object store

jkbase gives every project an S3-compatible object store
(`https://storage.<domain>`, SigV4, path-style, region `us-east-1`, quota
16 GiB / 1 M objects by default) and per-project access keys
(`jkbase access-key issue`). The alternatives were worse:

- **Blobs in rhypedb.** The database is sized for rows (4 GiB here), is
  backed up and restored as one unit, and has no streaming reads. Media would
  crowd out the data it exists to hold.
- **The app VM's disk.** A deploy replaces the VM, and one server instance
  would own the files.

So the bytes go to the object store and **every row about them goes to
rhypedb**. The store holds only opaque objects under `media/{uploadId}/file`
and `media/{uploadId}/thumb`; nothing in it is listed or served directly.

**The client.** [`rusty-s3`](https://crates.io/crates/rusty-s3), a sans-IO
SigV4 signer, with our existing `reqwest` + rustls/ring stack sending the
requests. `object_store` was the obvious first pick, but its S3 support
forces `aws-lc-rs`, a C build next to the workspace's deliberate
ring-only TLS. The full AWS SDK is far heavier still. rusty-s3 signs short
presigned requests (60 s) for `PUT`, `GET` (with `Range`), `HEAD` and
`DELETE`; the payload is sent over TLS as `UNSIGNED-PAYLOAD`. A test checks
our signatures with jkbase's own verifier (`jkbase-sigv4`, a dev-dependency
pinned by commit), so the platform will accept them.

The object store is a host the operator configured, not one named by a
caller, so the §8 outbound rules for caller-named hosts do not apply to it.
It still gets timeouts.

**Configuration** (all `jkbase secret`s, since the runtime clears the
environment):

| Variable | Meaning |
| --- | --- |
| `MEDIA_S3_ENDPOINT` | e.g. `https://storage.jkbase.app` |
| `MEDIA_S3_BUCKET` | a bucket created once by the operator |
| `MEDIA_S3_ACCESS_KEY_ID`, `MEDIA_S3_SECRET_ACCESS_KEY` | from `jkbase access-key issue --label re-ofscp-media` |
| `MEDIA_S3_REGION` | default `us-east-1` |
| `MEDIA_BASE_URL` | the origin attachment URLs use (`{origin}/media/…`); default `https://{DOMAIN}` |
| `MEDIA_MAX_UPLOAD_BYTES` | per file, default 25 MiB (26 214 400) |
| `MEDIA_USER_QUOTA_BYTES` | stored bytes per account, default 1 GiB |
| `MEDIA_BUFFER_BYTES` | upload bytes held in memory at once, default 256 MiB |

Tests plug an in-memory store in through `AppStateBuilder::media_store`;
the binary has no switch for it, so production can only store in the
object store.

**With none of the `MEDIA_S3_*` secrets set, media is off:** the server
starts and warns once, `POST /api/media` answers `503`, and discovery
leaves out `maxUploadBytes`. That is a labelled, short-lived state for a
deployment whose secrets are not set yet, not a supported configuration:
`POST /api/media` is required of every provider. Setting only some of them
refuses to start, naming what is missing.

## Uploading: `POST /api/media`

- **Who.** A signed local-account request. Remote actors get `403`
  (§5.8 allows it): their home provider answers for their quota and abuse.
- **The signer is verified first, then the body is buffered.** The
  signature covers the whole multipart body (§4.4), so the body must be
  buffered before any handler runs. For this route alone the signature
  layer checks the signer *before* reading it:
  - It runs §4.5 steps 1–4.
  - It refuses anyone but a local account with `403`, without resolving a
    key.
  - It verifies the signature (which covers the declared
    `X-OFSCP-Content-Digest`) and records the nonce.
  - Only then does it read the body and compare its digest (`400` on a
    mismatch).

  So nobody without a local account's key can make the provider buffer an
  upload. The changes from §4.5's order: a request failing both the
  digest and the signature gets the digest's answer last, and a body that
  does not match its digest has already used its (verified) nonce.
- **Body size, memory and time.**
  - The limit is two files plus 64 KiB of form overhead, instead of
    1 MiB.
  - The bytes are charged, as they arrive, to a provider-wide memory budget
    (`MEDIA_BUFFER_BYTES`). Each byte is charged three times: the buffered
    body, the multipart parser's copy, and the parts it hands out.
  - A request that would overdraw the budget is answered `503` with
    `Retry-After` at once rather than waiting, so a crowd of slow uploads
    cannot deadlock it. The budget is held until the response is made, or
    until the upload task finishes if the client has gone.
  - Each account may have two bodies in flight at once (`429` beyond), so
    one account cannot hold the whole budget.
  - A body must keep arriving: `408` after 30 s without a byte, or once it
    averages below 64 KiB/s (beyond a 30 s allowance), so a 25 MiB file
    has about 7 minutes.
  - A body over the route limit is `413`.
  - Without storage configured, the route answers `503` before the
    signature layer, so no body is read.
- **An upload runs to completion** in its own task, even if the client
  goes away, so a dropped connection cannot leave a charge or a `storing`
  row behind.
- **Parts.** `file` (required), `thumbnail`, `target`, `width`, `height`,
  `durationMs`. Any other part, or a repeated one, is `400`. A `file` or
  `thumbnail` over `MEDIA_MAX_UPLOAD_BYTES` is `413`.
- **`target`** is parsed as an authority and stored canonical; omitted or
  equal to our own domain, the upload is a *local upload*.
- **`mime`.** A type clients show inline (`image/*` but not
  `image/svg+xml`, `video/*`, `audio/*`) is recorded only when the bytes
  confirm it: we sniff the file's signature and record the sniffed type
  when it is an inline family, whatever the part declared. Otherwise we
  record the declared type when it is a well-formed, non-inline media type
  (parameters dropped, lower-cased), and `application/octet-stream` when it
  is absent, malformed, or an inline type the bytes do not confirm.
- **`size` and `hash`** come from the stored bytes; `hash` is
  `sha-256:<base64>` (standard alphabet, padded).
- **Dimensions and durations.** Images get `width`/`height` from their
  header (`imagesize`). Video and audio get them from their container
  (*Dimensions, durations and thumbnails* below). A supplied `width`,
  `height` or `durationMs` part is copied only for a value we did not
  determine; one that is not a non-negative decimal integer is `400`.
- **Thumbnails.** A `thumbnail` part must sniff as a raster image (PNG,
  JPEG, GIF, WebP, AVIF): anything else is `400`. Without one, we make one
  for a large image (below). Either is stored beside the file and returned
  as `thumbnail`, with its own id, URL, size, hash and dimensions. It is
  part of its parent: it cannot be posted as an attachment on its own, and
  it goes when the parent goes.
- **Quota.** Each account's stored bytes (file plus thumbnail) are counted
  in a `MediaUsage` row, charged by compare-and-set before the bytes are
  written. Nothing ever subtracts from it: whenever bytes are given back
  (an upload undone or removed), the row is recounted, by compare-and-set,
  as the sum of the account's `Upload` rows. Since a row is created before
  its charge and deleted before its recount, a crash or race in uploading
  or removing can only make the count too high (the safe side), and the
  next recount corrects it. The one exception is a guest merge cut short
  between moving the guest's uploads and settling both accounts' usage
  (decision 0032): the target then holds the guest's bytes uncharged, so
  it can upload up to its own remaining quota past the limit, until the
  resumed step, the merge's second pass or any recount of the target
  counts them.
  Over quota is `413`
  (`payload_too_large`, whose registry meaning covers "the provider's size
  limit").
- **Order of writes.** (1) Create the `Upload` row in state `storing`,
  which names the objects, with `sweep_at` = now + 24 h; (2) charge the
  quota; (3) write the objects; (4) create a `MediaObject` row per object,
  from when it is served; (5) mark the upload `live`, from when it can be
  used (a remote upload loses its `sweep_at` here). A failure undoes what
  was done, in reverse, and recounts the quota. If undoing fails too, or
  the process dies, the `storing` row stays, comes due after 24 hours, and
  the sweeper finishes the removal, so no object is ever left without a
  row naming it.
- **Recount (`media/recount.rs`).** Usage that a crash or a half-done
  write left too high would otherwise wait for that account's next
  give-back, so a background task also sets each account's usage to the
  bytes of its `Upload` rows, in every state. One look cannot tell drift
  from work in flight (an upload whose row exists but is not yet charged,
  a removal whose row is gone but not yet recounted, a guest merge between
  moving the uploads and recounting, decision 0032), so an account is corrected only when two looks at least ten
  minutes apart find the same usage and the same row total, by a
  compare-and-set on that usage. Work in flight changes one of the two
  well inside that time; drift does not. A step that stalled for longer
  leaves a new difference, corrected in turn, so it converges both ways.
  Each pass visits up to 500 accounts not visited since the current cycle
  began (`MediaUsage.recounted_at`, indexed), every ten minutes; the looks
  seen once are kept in memory, so a restart only delays a correction.
  So the invariant holds whatever a caller does, each pass also reads the
  next 2,000 `Upload` rows (wrapping round the table) and gives any
  uploader with no `MediaUsage` row one of zero, which is then corrected
  like any other; a caller that writes `Upload` rows need not charge first
  for the usage to come right, though it should, to be charged at once.
  An account whose recount fails is marked visited all the same, so it is
  retried next cycle rather than blocking the accounts behind it; a look
  that a whole cycle passed by (its account gone) is forgotten. `MediaUsage`
  rows written by `develop`'s media code before `recounted_at` existed have
  no such field, and a filter never matches an absent field, so the recount
  would never visit them. None exist anywhere that matters: `develop` is
  never deployed, and the media PR that reached `main` already wrote
  `recounted_at`.

## Serving: capability URLs on our own server

Every URL is `{MEDIA_BASE_URL}/media/{token}/{name}`: `token` is 192 bits from
the OS CSPRNG (base64url, 32 characters), independent of the upload id, the
content and the time; `name` is the filename made URL-safe, or `file`. The
server answers `GET`/`HEAD /media/{token}/{name}` itself, streaming from the
object store, because only that way can every response carry the headers
§5.8 asks for. (Object-store URLs, pre-signed or public, cannot send
`nosniff` or CSP.)

- **No credentials.** Clients never sign an attachment `GET` (§5.8). The
  route sits inside the signature layer all the same: on our own authority
  §4.5 applies unchanged to a request that carries `X-OFSCP-*` headers, so
  such a request must verify (a provider-signed one gets `403`/`401`, as
  everywhere). A request to `/media/` addressed to any other host (a second
  media host routed to this server) is served as unsigned whatever headers
  it carries, as §5.8 requires of a host that is not the provider's
  authority. Its CORS is §3.4's attachment form: `Access-Control-Allow-
  Origin: *`, never `Allow-Credentials`; a preflight is answered for
  `GET`/`HEAD` with `range` allowed, and the range, length, disposition and
  entity-tag headers are exposed.
- **Headers on every attachment response:**
  - `Content-Type`: the recorded `mime`;
  - `Content-Disposition: attachment` for every type that is not `image/*`,
    `video/*` or `audio/*`, and for `image/svg+xml`; `inline` otherwise;
    both with the filename (RFC 6266 `filename*`);
  - `Content-Security-Policy: sandbox; default-src 'none'; img-src 'self';
    media-src 'self'; style-src 'unsafe-inline'` on **every** response, as
    defence in depth: a file opened directly runs, if at all, in an opaque
    origin with no network access, while an image or a player opened
    directly still shows itself;
  - `X-Content-Type-Options: nosniff`;
  - `Cache-Control: private, max-age=31536000, immutable` (the bytes at a
    URL never change; we cannot know whether every message using it is
    public, so never `public`);
  - `Cross-Origin-Resource-Policy: cross-origin` (other providers' web
    clients embed our files), `Referrer-Policy: no-referrer`;
  - `ETag` from the hash, `Accept-Ranges: bytes`, and single-range
    `Range` requests (`206`/`416`), which `<video>` and `<audio>` need.
- **Unknown token** (never issued, or removed): `404`. **No listing**:
  nothing enumerates tokens, and the paths are redacted in logs like
  invite tokens are.
- **Origin.** §5.8 says a provider SHOULD serve attachments from an
  origin that serves no web client. Production gives attachments a host of
  their own (*Hosts* below), which meets it outright. With the default
  `MEDIA_BASE_URL` they share `DOMAIN`, which still serves no web client
  once the console has its own host; every attachment response is
  sandboxed by CSP, so a file cannot act with that origin either way.
  `MEDIA_BASE_URL` is an origin only, because `/media/` is the one path the
  server routes attachments on.
- **All URLs are stable**: no short-lived URLs and no `expiresAt`. Avatars,
  reaction images and remote uploads must be stable anyway, and serving
  from our own server makes stable URLs cheap. Revocation is by removal
  (below).

## Hosts

Up to three hosts route to the one server, and each serves only its own
surfaces (`src/hosts.rs`, a layer outside the signature layer, so a refused
request is never authenticated or read):

| Host | Set by | Serves | Anything else |
|---|---|---|---|
| console host | `ADMIN_BASE_URL` | `/api/admin/…`; jkbase serves the console's files at `/` | `404` |
| attachment host | `MEDIA_BASE_URL` | `/media/…` | `404` |
| `DOMAIN` (and any other host) | `DOMAIN` | the OFSCP API | `404` for `/api/admin/…` and `/media/…` once they have hosts of their own; `301` from `/admin[/…]` to the same path on the console host |

- `ADMIN_BASE_URL` is required whenever the admin API is on
  (`ADMIN_SECRET_KEY` set). Where the console's files are served is a
  deployment fact the server can't see, and a wrong guess left the
  console unusable: its page on its own host would be refused by an
  `Origin` check expecting `DOMAIN`. Naming `DOMAIN` itself keeps the
  console on the provider's host, for a single-host or local deployment
  (that needs a `jkbase.toml` serving the console on `DOMAIN`; ours gives
  it its own host). `MEDIA_BASE_URL` left unset, or naming `DOMAIN`,
  keeps attachments on `DOMAIN`.
- A host of its own means another host name, not another port:
  browsers don't isolate cookies by port, so `DOMAIN`'s host on another
  port is refused, and so are a console and attachment host that differ
  only by port. The console and attachments may share `DOMAIN` (both
  variables naming it); the console's cookie then reaches attachment
  requests, which are sandboxed by CSP and never read cookies.
- A host that is none of the configured ones (an alias, an IP, a
  `Host` with a trailing dot) is treated as `DOMAIN`, so it never reaches
  the console's or the attachment host's surfaces.
- CORS preflights are answered by the CORS layer, outside this split
  (decision 0007). A preflight carries no credentials and gets no body, so
  answering it on any host discloses nothing.
- **Why the console moved too:** with the console at `DOMAIN/admin`, the
  OFSCP API and the console shared an origin, so the console's cookie and
  origin checks had to share it with every OFSCP client. On its own host,
  the console's session cookie is `__Host-` scoped (decision 0005), its
  `Origin` check accepts only that host, and `DOMAIN` serves no web client
  at all.
- **The old path:** `/admin` on `DOMAIN` routes to the app (`jkbase.toml`)
  and answers `301` to the console host, keeping the rest of the path and
  the query. The target's origin is fixed by configuration, so the
  redirect can't be turned into an open one.
- **Production:** the console at `https://re-ofscp-admin.jkbase.app` (the
  `domain` of `[sites.admin]`) and attachments at
  `https://re-ofscp-media.jkbase.app` (`jkbase domain add re-ofscp-media`).
  jkbase routes by path on every host, so `[routes]` send `/api/*`,
  `/.well-known/*`, `/media/*` and `/admin` to the app whichever host is
  asked, and this split is what keeps each host to its surfaces.

## Attachments in messages, avatars, reactions

- **Messages.** With media configured, `media::HostedUploads` replaces
  `NoUploads`. A hosted attachment is one whose `id` names a live `Upload`
  row (not a thumbnail's id). The existing checks then apply unchanged
  (uploader is the author, local target, `mime`/`size`/`hash` equal, our
  record stored). An attachment of an upload being removed is `400`, as an
  unknown upload.
- **Avatars** (§6.3). `PATCH /api/me/profile` accepts an `avatar` that is
  one of our attachment URLs (the file's, not a thumbnail's), of a live
  local upload by the caller, with an `image/*` `mime`. Everything else is
  `400`, including every URL we do not host: we follow the SHOULD and never
  fetch a remote avatar. Without media configured every avatar URL is
  `400`; `null` (remove) is always accepted.
- **Group avatars** (§5.5 *Setting a group's avatar*; `groups/avatar.rs`).
  `POST /api/groups` and `PATCH /api/groups/{groupId}` (`manage`, checked
  first, so a non-manager gets `403` before any avatar check) take an
  `avatar`, stored in its own `Group.avatar` column. `null` clears it. A
  value equal to the avatar the group returns is no change and is not
  checked, so a manager who sends back the group as read, with another
  edit, is not refused for another manager's avatar. Any other value must
  be `https` (`400` otherwise), then: a URL on our media origin must be
  the file URL of a live local upload by the caller with an `image/*`
  `mime` (the user-avatar rule, `Media::avatar_upload`), which a remote
  caller never has, so the MUST on another actor's upload refuses it; a
  URL we do not host is refused from a local caller (whose client uploads
  here) and accepted from a remote manager (the spec's MAY), stored as
  given and never fetched. Without media configured, a local caller's
  avatar is always refused and a remote manager's is accepted as above. A
  refusal fails the whole request, changing nothing. A hosted upload is
  claimed as holder `g {groupId}` before the write (a new group's id is
  chosen before its row is written, so the claim can name it), the write
  checks the claim is under `CLAIM_WRITE_SECS` old (`503`, `Retry-After:
  1`, otherwise), and the group's former uploads are released before and
  after the write, as for a profile. Deleting a group releases them once
  its rows are purged (by the request, or by the groups sweeper). A
  group being deleted holds nothing. A stored non-`https` avatar is never
  returned and is cleared by the group's next write. We hold no copies of
  remote groups, so there is nothing to filter on the receiving side.
- **Reaction `image`.** Still any `https` URL (§7.1). When it is the URL of
  a live local upload by the reaction's author, the reaction references
  it; anyone else's upload is only a string, and does not keep it. A
  reaction whose claim fails (the upload is being removed) is still
  stored, with the URL, holding nothing. Reactions now get their id
  (`rct_…`) before they are stored, so the use row can name it.
- **Tombstones.** Deleting a message ends its attachments' references (the
  body is cleared, §7.1), but its reactions stay until the message is
  reaped, and so do their images' references. Closing a channel ends all
  of them when its rows are purged (`Messages::sweep` releases the log's
  scope). A conversation pointer's `lastMessage` is not a reference.
- **We never fetch a remote media URL.** §5.8 says a provider SHOULD NOT
  fetch attachments on a client's behalf, and §6.3 lets us refuse remote
  avatars. So no code path here fetches one, and the §8 outbound rules
  have nothing to cover; a future fetch must go through `outbound`.

## Revocation: references and the sweeper

- **A reference is a row.** `UploadUse { key: "{uploadId} {holder}",
  claimed_at }` where `holder` is `m {messageId}`, `a {handle}`,
  `g {groupId}` (a group's avatar), `r {reactionId}` or `p icon` (the
  provider icon, *Provider icon* below), and `scope` is the
  channel log of a message or reaction (empty for an avatar). It is created (or its `claimed_at`
  refreshed) *before* the message, profile or reaction that holds it is
  written. It is deleted only by the sweeper, once its holder no longer
  holds the upload.
- **Claiming an upload is compare-and-set.** After upserting its use row, a
  writer bumps `Upload.claims` guarded on the upload still being `live`
  and `claims` unchanged (rhypedb guarded writes are compare-and-set per
  object, decision 0012; it retries on a lost race). The sweeper removes
  an upload only by moving it to `removing` with a write guarded on the
  `claims` value it read *before* listing uses. So either the writer's
  bump lands first and the sweep's guard fails, or the sweep lands first,
  the writer's bump fails, its use row is dropped, and its write is
  refused as an unknown upload (`400`). A message can never be stored
  naming an upload the sweeper removed.
- **Claims are short-lived.** A use row younger than ten minutes
  (`STALE_SECS`) counts as held whatever its holder says, because its
  writer may not have written yet. So a writer must finish soon after its
  claim: just before the write it checks that the claim is under two
  minutes old (`CLAIM_WRITE_SECS`), and answers `503` (`Retry-After: 1`)
  otherwise. A writer that stalls past that never writes, and a stale row
  is checked against its holder like any other.
- **Releasing is a hint.** When a holder drops uploads (an edit that leaves
  attachments out, a delete, a new or removed avatar, a removed reaction,
  a reaped channel) it bumps their `claims` and lowers `sweep_at`, guarded
  on `claims` too. It does so twice: before its write, to now + ten
  minutes, so that a crash after the write still gets the uploads
  rechecked, and after it, to now. Uploads the holder still carries are
  not released. The sweeper never trusts the hint: it removes only what
  no holder holds.
- **The sweeper** (`Media::sweep_forever`, a background task started by
  `main` like the replay janitor, every minute) visits uploads whose
  `sweep_at` has passed: a new upload gets `sweep_at` = created + 24 h
  (the pending period §5.8 asks us to keep), and every release lowers it.
  For a live local upload it checks each use row against its holder (does
  the message exist, undeleted, with the attachment in its current
  version? is it still the user's or the active group's avatar? does the reaction still exist,
  by the uploader, with that image?). A held upload gets `sweep_at` = 0
  (no visit until the next release). Fresh rows put the visit off until
  they are stale. Stale rows whose holder no longer holds the upload are
  deleted (guarded on `claimed_at`, so a refreshed claim survives), which
  also clears rows left by a writer that crashed between its claim and its
  write. With no use left, the upload is moved to `removing` (the guarded
  write above), then its `MediaObject` rows are deleted (so its URLs
  answer `404` at once), then its objects, its use rows and its `Upload`
  row, and the quota is recounted. A failure leaves it `removing`, and a
  later pass finishes it. An upload still `storing` when it comes due is
  removed the same way. Removal happens within minutes of the last
  reference ending, well inside §5.8's recommended 24 hours.
- **A pass is bounded.** It visits at most the 2,000 uploads whose
  `sweep_at` came longest ago (`MediaRows::due`, `media/due.rs`). The
  pinned rhypedb cannot order a query, so the pass reads every due row by
  ranges of `upload_id` and keeps only the oldest 2,000 as it reads:
  memory per pass is that plus one range of 200, however many are due.
  Its reads are not bounded: a pass makes about one query per 200 due
  rows, until rhypedb can order a query.
- **A removal that fails backs off.** When the object store fails to
  delete a `removing` upload's objects (its URLs already answer `404`),
  its `sweep_at` is pushed to now + one minute, doubling with each further
  failure up to an hour, counted in `Upload.removal_failures`. The write
  is guarded on the upload still being `removing` with the `claims` and
  `sweep_at` the pass read, so it cannot undo a release or another pass's
  removal that landed meanwhile. So removals that keep failing go to the
  back of the queue rather than filling every pass, and newer uploads are
  still removed on time.
- **Remote uploads** never keep a `sweep_at` once live, and are never
  claimed or released: their uses are on providers we cannot see. They
  are kept as long as the account is (accounts are disabled, never
  deleted, decision 0004).
- **Guest upgrades** (decision 0032) move a guest's avatar uses to the
  account it becomes or merges into (`MediaRows::move_avatar_uses`),
  afresh and released, so the target's avatar decides. While a claim's
  reserved handle is still pending, its use holds what the guest's
  avatar holds. A reaction's holder check compares only its `image`,
  not its author, since an upgrade re-keys reactions and uploads in
  separate steps. The uploads move first, and then both accounts are
  recounted from the rows they own (`MediaRows::settle_moved_usage`), so
  no recount in between can leave the target uncharged for them.
- **No upload predates targets** here, so the one-time decision for
  untargeted uploads never arises. Uploads do predate `claims`: the
  first media PR reached production without it (see *Upgrading from
  PR 1 data*).

## Upgrading from PR 1 data

The first media PR was deployed (v31) before `Upload.claims` and
`UploadUse` existed. Adding them is safe in rhypedb, but every upload v31
wrote reads `claims` back as absent, and no filter on `claims` matches an
absent value (not even `== null`, at the pinned commit). Two things would
break on the first deploy:

- **Old uploads.** They cannot be read as references (`UploadRow`), nor
  claimed, and they are due (v31 set `sweep_at` = created + 24 h on local
  uploads and never cleared it), so the sweeper would meet them first and
  every pass would end in a database error.
- **Reaction images.** v31 refused local authors' attachments and every
  avatar, but took any `https` reaction `image`, so a reaction may name one
  of our attachment URLs with no use row behind it. Once the uploads were
  readable the sweeper would remove them, and the images would break.

`Media::backfill` (`media/backfill.rs`) mends both, in an order a crash
at any point leaves to the next run: it reads every `Upload` row (by
ranges of `upload_id`) for those lacking `claims`; it writes the use row
of every reaction whose image is one of those uploads and which the
upload would be held by under the rule above (a live local upload of the
reaction's author), through the claim path's own `upsert_use`, which
refreshes an existing row rather than adding one; and only then gives
each of those uploads `claims` = 0. Its write cannot be guarded on
`claims` being absent, so it is guarded on the `state` and `sweep_at` it
re-read, and skipped if the row has `claims` by then. The one write it
cannot see, a claim's bump, never runs meanwhile, as below; nor does a
second process (decision 0028). Uploads that no reaction of their own
author holds are then removed by the sweeper's first pass, as in v31
they could hold nothing else; someone else's upload in a reaction is
only a URL, as for a new reaction. A local user's reaction on a channel or DM homed
on another provider has no `Reaction` row here, so nothing holds its
image either: that upload is removed too, and the image breaks on the
remote side, as PR 2's rule has it for a new reaction.

It runs before anything reads an upload as a reference: every read of
an `Upload` row as a reference (`Media::hosted`), every claim and release,
and every sweeper pass first awaits it (`media/ready.rs`). `main` starts
it before serving and waits for it up to the startup limit, so in
practice nothing waits. With nothing to mend it only reads; it reads
every upload on each start, which also keeps it right after a rollback
to v31 and back.

**When it fails** (the database is down, or a row it cannot read), the
background owns the retry, not requests:

- *Background* callers (`main`'s startup task and the sweeper, which
  runs every minute) run it again after a backoff of 60 s, doubling with
  each failure in a row up to 16 minutes, and wait for a run in progress
  however long it takes.
- *Requests* never run it after a failure. They wait for a run in
  progress up to 5 s, and otherwise answer 503 with `Retry-After`
  (`DbError::Unavailable`), as for any database outage. The only run a
  request starts is the first one in a process (a test, or a request
  that beats `main`'s task to it).

So a broken row cannot make every request re-read every upload, and a
burst of requests during an outage costs one run a minute at most, not
one each. A run that is dropped (its task cancelled or panicking) is not
a failure: the next caller runs it at once. So a backfill that panicked
on every run would be run again by every caller, as before this backoff;
a panic is a bug to fix, not a state to pace.

### Retiring the backfill

The backfill exists only for rows v31 wrote. Once every deployment is
past it, and none can roll back to v31, it is dead weight: every start
reads every upload, and every request awaits it. Its removal is its own
PR, once the release that brought `UploadUse` has been deployed
everywhere and no deployment can go back to v31:

1. Confirm on each deployment that no `Upload` row lacks `claims` (the
   backfill's own step 1, run as a query, finds none).
2. Remove `media/backfill.rs` and `media/ready.rs`, the `Media::ready`
   awaits in `hosted.rs`, `refs.rs` and `sweep.rs`, `main`'s startup
   task, and `tests/media_backfill.rs`.
3. Leave `UploadRow` strict: a row without `claims` after that is a bug
   to fail loudly on, not one to mend.

**`UploadRow` stays strict.** It could read an absent `claims` as 0
(`#[serde(default)]`), but every guarded write compares `claims` with
the value read, and an absent value never compares equal: such a row
would read fine and then fail every claim, release and removal as
"contended", far from the cause. Keeping the field required makes the
invariant (every row has `claims`) something the backfill establishes
before any reader runs, and a row that broke it would fail loudly at
the read. Only the backfill reads `claims` as optional.

## Dimensions, durations and thumbnails

§5.8 says a provider SHOULD set `width`, `height` and `durationMs` from the
bytes where it can, and MAY make a thumbnail. `src/media/probe.rs` does both
after the upload is read and before anything is stored.

- **Video and audio** are read with `symphonia`, built for the containers
  only (MP4/M4A, Matroska/WebM, Ogg, MP3, FLAC, WAV, ADTS AAC): it reads
  headers and decodes no sample. A video gets its first video track's
  `width`/`height`; audio never gets a size. `durationMs` is the
  container's own duration where it states one, else the longest
  track's. A container it cannot read gives nothing, and the
  supplied values stand.
- **Thumbnails** are made with `image` (PNG, JPEG, GIF, WebP) only for an
  image whose larger side is over 480 pixels and that the uploader sent no
  `thumbnail` for. It is scaled to fit 480×480, keeping its shape, and
  turned upright by its EXIF orientation, and encoded as JPEG (quality
  82), or PNG when a pixel is not opaque. It is
  dropped when it would not be smaller than the original. It counts
  against the uploader's quota like a sent thumbnail.
- **Limits.** Decoding is bounded: the image's declared size must be at
  most 50 megapixels, the decoder refuses to go past that declared size or
  to allocate over 256 MiB, and at most two probes run at once,
  each on a blocking thread, holding their place until they end even if
  the request is dropped. A probe that fails or panics gives nothing;
  the upload still succeeds.
- **Poster frames** (decision 0039). An H.264 video in MP4 or QuickTime
  that the uploader sent no `thumbnail` for gets one made from its first
  keyframe, decoded by OpenH264 in a worker process under memory, CPU,
  time and size limits. Any other video (WebM, HEVC, …), or one that does
  not decode, keeps the uploader's `thumbnail` part, or has none.

## Two-step uploads

§5.8 lets a provider offer `POST /api/media/uploads` (OPTIONAL), answered
with `{ uploadUrl, attachment }`; the client `PUT`s the bytes to
`uploadUrl`. We offer it (`src/media/presign.rs`), with the bytes sent to
our own server rather than straight to the object store, so the §5.8
`mime` guard runs on the `PUT` itself and a refused `PUT` fails.

- **The request** is a signed JSON object from a local user (`403` for
  others, as for `POST /api/media`). `target` is §5.8's field; the rest
  are ours: `size` and `hash` (required), `mime`, `filename`, `width`,
  `height`, `durationMs`. Any other field is `400`. `size` and `hash` are
  required because the returned `Attachment` must already hold the values
  a message is checked against (`size` is required in it, and `hash` is
  compared when present), and the client places it unchanged. `size` over
  `MEDIA_MAX_UPLOAD_BYTES` is `413`; `hash` must be as we write it
  (`sha-256:` and padded standard base64 of 32 bytes). `mime` is recorded
  as its essence, or `application/octet-stream` when absent.
- **Records.** The `Upload` row is created in state `awaiting`, charged
  for `size` at once, with `sweep_at` an hour on. Its `UploadSlot`
  (schema) holds the SHA-256 of the 192-bit secret in `uploadUrl`, so a
  reader of the database cannot send the bytes. `uploadUrl` is
  `{MEDIA_BASE_URL}/media/uploads/{id}/{secret}`, on the attachment host.
- **The `PUT`** is unsigned: the URL is the capability. The upload is
  found before any of the body is read (`404` for a wrong secret, an
  unknown id, a passed window or bytes already sent), and the body is
  read like a `POST /api/media` body: from the same `MEDIA_BUFFER_BYTES`
  budget (charged once, as nothing parses it into parts), under the
  uploader's name for the per-account limit, up to the declared `size`
  (`413` past it, the upload still awaiting). Then:
  - bytes of another size or hash: `400`, and the upload still awaits
    them;
  - a type clients show inline that the bytes' signature does not
    confirm: `400`, and the upload is discarded with its charge (§5.8
    MUST; recording `application/octet-stream` instead is not an option,
    since the client already holds the attachment);
  - otherwise the bytes are probed as above, and the row moves from
    `awaiting` to `storing` by compare-and-set, so one `PUT`, or the
    sweeper, wins (the loser gets `409` if the bytes were taken, `404` if
    the upload was swept). The row counts a generated thumbnail before it
    is charged, as a single-step upload's row does; one the quota cannot
    hold, or whose charge fails, is left out of the row again. The record
    gains what the bytes showed, and the upload
    is stored and made live as a single-step one is. Its 24-hour pending
    period starts then (§5.8: "for a pre-signed upload, after it
    completed"). The answer is `204`.
- **Not completed** within the hour, the sweeper removes the row and its
  slot and gives the charge back. Until it is `live`, a message naming
  it is refused like an unknown upload.
- **CORS.** `uploadUrl` paths have their own scope (`src/cors.rs`):
  `Access-Control-Allow-Origin: *`, no credentials, and a preflight
  allowing `PUT` and `content-type` (§3.4).

## Discovery

`capabilities.limits.maxUploadBytes` is `MEDIA_MAX_UPLOAD_BYTES` when media
is on.

## Provider icon

§3.1's `provider.icon` is OPTIONAL and set by the operator out of band: it
MUST be `https`, SHOULD be the provider's own upload with an `image/*`
`mime`, MUST be stable (no `expiresAt`), and references its upload until
it is changed or removed (§5.8 *Revocation*). Here (`provider_icon/`,
`admin/routes/provider.rs`):

- **Set by uploading the image to the admin API.** `PUT
  /api/admin/provider/icon` with the image's bytes as the body (any
  declared type; the bytes decide), `DELETE` to remove, `GET` to read
  (`ProviderIconState` in `crates/re-ofscp-types/src/provider.rs`). Setting
  and removing need the **owner** role, like the federation mode: the icon
  is how the whole provider presents itself. Reading needs read-only. Each
  goes through the admin session, its CSRF token, and the audit log
  (`provider.icon_set`, `provider.icon_remove`, target `icon`; the detail
  names the upload). Admins can't name an existing upload: users' uploads
  are theirs, and a URL field would invite a remote one.
- **The same checks as every upload.** The body is bounded by
  `MEDIA_MAX_UPLOAD_BYTES` (`413` over it, read with the same cap with or
  without `Content-Length`), stored by the upload path itself, and must be
  a raster image the bytes confirm, of the thumbnail types every client
  draws (`ICON_TYPES`: PNG, JPEG, GIF, WebP, AVIF; `400` otherwise, SVG
  included, since it can carry script). Without media there is nothing to
  host it: `PUT` is `409`; `DELETE` still clears a leftover row.
- **Owned by the provider, charged to nobody.** The upload's `uploader` is
  `provider` (`media::PROVIDER_OWNER`), which has no `@` and so is never
  an actor. Its `MediaUsage` row counts it, with no quota: no user pays for
  the operator's icon. No user can use it either: an upload whose owner is
  `provider` is no one's attachment, avatar or reaction image
  (`hosted_from` ignores it).
- **Holder `p icon`.** The upload is claimed for `p icon` before the
  `ProviderIcon` row (one row, `name = "icon"`, with the upload id, URL,
  and who set it when) names it; the sweeper keeps it while the row's URL
  is the upload's. The steps are a group avatar's: store, claim, ask for a
  recheck of every other upload the icon has held a little later (in case
  the process stops before the next step), write the row while the claim
  is fresh (`503` otherwise), publish, then recheck now. So a replaced or
  removed icon's upload is deleted at the next sweep.
- **Discovery, and caching.** The discovery document is serialized once
  and again on every change, in this process (the provider runs as one,
  decision 0005 *Single instance*), so the next fetch here has the new
  icon. It is served with `Cache-Control: public, max-age=300,
  must-revalidate` as before, so a client or provider holding the old
  document may show the old icon for up to five minutes; its upload can
  be gone by then, which only costs that client a missing icon. Until the
  stored icon has been read after a start, discovery is served without
  one and with `no-cache`, so nothing caches the gap; the first fetch
  reads it (retried at most every two seconds while the database is
  down). Discovery carries the icon only while media is on and its URL is
  `https`; a development provider with a plain-`http` media origin keeps
  the setting and publishes none.
- **The console's *Provider* screen** shows the icon and whether discovery
  carries it, and lets owners upload a new one or remove it
  (`admin-web/src/ui/provider.rs`).

## Later PRs in this series

The first PR stores, serves and advertises uploads; the second adds
attachments, avatars, reaction images, references and the sweeper.

- Poster frames for video: a decoder in a separate process, so a hostile
  file cannot take the server down. Done for H.264: decision 0039.
- Fetching and caching a remote manager's group avatar that we do not
  host (§5.5 MAY), so viewers are not sent to its home provider. The
  fetch must go through `outbound` (§8); until then it is stored as given
  and never fetched.
