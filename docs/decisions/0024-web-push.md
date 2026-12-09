# 0024: Web Push

- **Status:** accepted
- **Date:** 2026-11-30
- **Spec:** §10.3 *Web Push* (lost-conn/ofscp#13; lost-conn/ofscp#49),
  §10.1 *When entries are created*, §2.2 (canonical authorities), §8 *Outbound requests* and
  *Authorization*; schemas `push-public-key-response.json`,
  `push-subscribe-request.json`, `push-payload.json`; RFC 8030, 8188, 8291
  and 8292
- **Security requirements:** 1 (local-account endpoints refuse remote
  signers), 3 (outbound requests), 5 (effective read access), 7
  (notifications never disclose a message)

DMs are not built, so nothing pushes them. A push's contents come from a
`push::Source`, which the feed implements; that is where DMs would join.

## Decisions

### The VAPID key (`src/push/vapid.rs`)

- It is the secret `VAPID_PRIVATE_KEY`: a P-256 private key, 32 bytes,
  base64. Set it once, and keep it:

  ```bash
  jkbase secret set VAPID_PRIVATE_KEY=$(openssl rand -base64 32)
  ```

  About one random value in 2³² is not a valid key; the server then refuses
  to start, naming the variable, as for every malformed secret.
- **Unset, Web Push is off.** The server starts and warns once; the three
  routes do not exist (`404`, signed or not); nothing is queued. lost-conn/ofscp#49
  says so of a provider without push, as §10.1 does of a feed that is not
  offered.
- **Not in the database**, which is backed up and restored on its own
  schedule: whoever held a backup could push to our users. **Not derived from
  `PROVIDER_SIGNING_KEY`:** rotating that key must not end every
  subscription, which a browser binds to the key it subscribed with.
- Each subscription stores the public key it was made under. After the
  secret changes, older rows are not sent to (the push service would refuse
  them); a client that subscribes again updates its row.
- Tokens (RFC 8292) are ES256, for the endpoint's origin, good for 12 hours,
  with `PROVIDER_CONTACT` as `sub`, made for each request.

### Endpoints (`src/push/routes.rs`, `request.rs`)

| Route | Auth | Answers |
| --- | --- | --- |
| `GET /api/push/public-key` | optional | `200` `{publicKey}` |
| `POST /api/push/subscribe` | signed, local | `201` `{id}`, `400`, `403`, `409`, `429`, `503` |
| `POST /api/push/unsubscribe` | signed, local | `204`, `400` |

- A body is at most 8 KiB, an endpoint at most 2048 bytes, as sent and in
  canonical form.
- **Endpoint:** an `https` URL without credentials or a fragment, whose
  authority canonicalizes (§2.2; no IPv6 literals, as everywhere). It is
  stored and compared in canonical form, so every spelling of it is one
  subscription. `400` for our own authority and for an IP literal that is not
  public. Names are not resolved here, but at every connection.
- **Policy:** the federation policy (§8 *Authorization*) covers the
  endpoint's host, as §2.2 implies by listing push endpoints among the
  authorities canonicalized before an allow/deny check. After the `400`
  checks a denied host is `403` `federation_denied`, and `503` while the policy is not loaded. An
  allowlist-mode provider must list the push services it permits.
- **Keys:** `p256dh` must be an uncompressed point on the curve, `auth` 16
  bytes; base64url, padded or not.
- **Rebinding:** the row's key is the endpoint's SHA-256 (`@unique`). A
  subscribe creates that row, or updates it, replacing its keys; the id stays
  the row's. A user's own row is always updated. **Another user's moves to
  the caller only if `keys.auth` is the stored one** (lost-conn/ofscp#49
  §10.3): the decoded bytes, compared in constant time. Otherwise it is `409`
  `conflict` and nothing changes: not the row, not the caller's other
  subscriptions, not what is remembered of them. So knowing an endpoint is
  not enough to stop its owner's pushes; whoever shares the browser has the
  secret too. The update is made only if the row still has the `rev` the
  decision was made on (a per-object compare-and-set, 0012), and is decided
  again otherwise, so no move rests on a secret replaced meanwhile. A
  `409` counts against the rate below, which is checked before it (after the
  `403`).
- A row counts as its owner's for as long as it exists, whatever became of
  their account or device key. A revoked key's row is deleted (below), and
  until then it is `409` to anyone without its secret: §10.3 makes no
  exception for it.
- **A subscription belongs to the device key that signed its latest
  subscribe**, so a lost or logged-out device gets no previews. Revoking the
  key (or disabling the account) deletes its subscriptions in the background,
  tried again while it fails (*Dead subscriptions*, below). If a subscribe
  lands just after it, or the removal is given up, the next push finds the
  key revoked, sends nothing and deletes the row. A client that changes its
  key must subscribe again with the new one, before or after.
- **Eight subscriptions per user.** One more drops the one subscribed
  longest ago. There is no endpoint to list them with, so a refusal could not
  be acted on.
- 20 subscribes at once per user and 20 a minute after that, then `429`.
- Unsubscribe deletes the caller's row for the endpoint and answers `204`
  whether or not there was one, so it tells nothing about anyone else's.
- When the database is unavailable or busy, or a write's outcome is unknown,
  subscribe and unsubscribe answer `503` with `Retry-After: 1`. Either may
  be sent again as it is: it leaves the same rows whether or not the failed
  attempt landed.

### Queueing (`src/push/queue.rs`)

- When a feed entry is announced, its owner can still read the channel and
  has no live connection, a job is offered: the owner, the entry's type, and
  the message's, channel's and group's ids, with nothing of the message.
- Offering takes a lock and returns. It never waits and cannot fail, so a
  push neither delays nor fails a create. Its work is not back-pressure on
  the poster (as 0023's queue is): the feed entry is the record, and the push
  only a hint of it, so past a bound pushes are **dropped**: a user's oldest
  past 16 of theirs, the new one past 8192 in all. Drops are logged at each
  power of two. A ring-ended push gives way to no other kind
  (0028, **Pushes and missed calls**).
- **Two lanes** (`src/push/lane.rs`), each with its own queue, bounds, rate,
  drainers and rests: mentions and replies, and `message` entries. One
  message makes a `message` entry for every `all`-mode member, so a busy
  channel may fill its own lane but takes no mention's place, turn or rate.
  The lanes share two things. A subscription that fails for a `message` entry
  is left alone (below) for mentions too. And the 64 slots of one service
  (below) are for both, so while that service stalls, `message` pushes can
  take slots that mentions then wait for, or are dropped for want of.
- **A user known to have no subscription is not queued.** The first push to
  one reads that there is none; this is remembered (of at most 100,000 users,
  then forgotten) until they subscribe, for at most 10 minutes. So an offline
  user who never subscribed usually costs one read in that time, not one per
  message.
- At most 16 pushes are handled at once (12 and 4), one per user and lane,
  users taking turns. A third lane, for direct calls' ring and ring-ended
  pushes, has 4 drainers of its own on top (0028, **Pushes and missed
  calls**).
- **A user whose push service took more than a second rests**: for four times
  as long as it took (requests, and the waits its failures caused), that
  user's pushes of that lane whose turn comes are dropped. It does not matter
  whether the push was accepted, and subscribing again changes nothing. Our
  own reads and waits for slots are not counted. So, while our database is
  quick and the service has free slots, a user with a stalling service holds
  a drainer of a lane for about a fifth of the time at most. Without a free
  slot a push holds one for 4 s of retry waits and no rest follows; and many such accounts together can still slow
  everyone's pushes (there is no open registration). The price is that their
  other browsers miss pushes meanwhile. A ring push is put off until the
  rest ends instead (0028): put-off pushes wait outside the user's line, at
  most 16 per user (the oldest gives way) and counted toward the 8192, and
  when their time comes they join the line in the order they were put off,
  under its rules. A graceful shutdown drops them rather than waiting.

### Delivery (`src/push/deliver.rs`)

- A push goes to all its user's subscriptions at once: those under our
  current key and not being left alone (below).
- **Rate:** 10 pushes at once per user and lane, and 20 a minute after that;
  the rest are dropped (their entries stay in the feed). A push counts when a
  check first finds it may be sent.
- **Every attempt**, retries included, first takes its outbound slots, and
  then reads afresh, in this order: the message (it exists, is not deleted,
  is in that channel, and what it says now); that the user can read the
  channel, that their account is active, and that their notification mode
  still allows the entry; that they have no live connection by now; that the
  device key the subscription was made with is not revoked; and that the
  subscription's row is the same one, still theirs. If any of it fails, or cannot be read, nothing is sent.
  These reads get 2 s between
  them, past which nothing is sent; between the last and the request nothing
  else is awaited.
- **Outbound:** through the guarded client of 0006 (https only, every
  resolved address public, no redirects, no proxy, the federation policy
  checked when reserving and again when sending), with 5 s per request.
  `OUTBOUND_ALLOW_HOSTS` does not apply: it lets the provider reach an
  internal peer, and here users choose the host and the path. Only an
  answer's head is read. Pushes have their own slots (128, and 64 per
  registrable domain), so they cannot starve key fetches, nor the reverse.
- **Headers:** `TTL: 86400`; `Urgency: high`, or `normal` for a `message`
  entry. No `Topic`: the payload's `tag` collapses notifications where they
  are shown, without a push service learning which belong together.
- **Encryption:** RFC 8291 with a fresh key and salt per request, one record,
  every plaintext padded to 3072 bytes so that a push's size says nothing
  about its text.
- **Answers:** `2xx` is success. `404` and `410` delete the subscription,
  unless it was subscribed again since it was read (`rev`). `429`, `5xx`,
  network errors and having no free slot are tried again: three attempts,
  after 1 s and 3 s, none starting that could not end within 20 s of the
  first (slot, checks and request included), and none before a longer `Retry-After`. Anything else (including
  `401` and `403`, which can be our own fault, and timeouts, which would hold
  the slot as long again) is not retried and deletes nothing.
- **A failing subscription is left alone** for 30 s, doubling with each
  failure in a row up to 6 h, and for its `Retry-After` within the same
  bound. A success, or subscribing again, ends that.
  Having no slot or a failed check does not count as its failure; a network
  error does, though it may be ours.

### Dead subscriptions (`src/push/removals.rs`)

- A subscription is dead when its push service answers `404` or `410`, or
  its device key is revoked (at a push's check, or announced by the
  accounts). Its row is deleted at once, unless it was subscribed again
  since it was read (`rev`).
- **A delete that fails** (the database unavailable, a write conflict) is
  kept in memory and tried again after 1 s, doubling up to 60 s, ten tries
  in all. **Meanwhile nothing is pushed to that row**: delivery skips a row
  whose removal is pending. A row subscribed again since has a new `rev`,
  so it is neither skipped nor deleted, and the retry that finds it so is
  done. A revoked key's rows are removed the same way: read as the
  revocation is announced, each deleted on its own, and the read itself
  tried again if it fails. When every key of an account stopped verifying
  (`key_id` none), every read, the first included, takes only the rows
  last subscribed no later than the revocation, since the user may have
  signed in and subscribed again before it.
- At most 4096 removals are kept. One more, one given up on, and those kept
  at shutdown (after the push queue's drain) are dropped, and logged.
- **The database stays the truth.** What is kept is per process and lost
  with it. A row it leaves behind is not lost track of: a dead endpoint
  answers `410` to the next push (after a restart too), and the cycle
  starts again; a revoked key's row is never sent to, since every attempt
  looks the key up, and is deleted by the next push to its user. A row
  last subscribed in the same millisecond as others of its user can have a
  later time than the revocation, and an every-key read then leaves it; it
  is not sent to while its keys do not verify, and the next push to its
  user deletes it.

### What a push says (`src/push/preview.rs`, `src/notifications/push.rs`)

- `title`: `New mention from alice` (or `reply`, `message`). A remote author
  is named with their domain, so `alice@b.example` is never shown as a local
  `alice`.
- `body`: the message's text as it is when sent, on one line, without
  control and text-direction characters; of `text/html`, the text without
  its markup; of a message with no text, its title. At most 120 UTF-16 code
  units (so at most 120 characters however counted), cut with an ellipsis.
- `tag`: `chan:<groupId>`. `data`: the type and the ids, as §10.3 shows.

### Where the spec is open

Questions Q21 to Q25 and Q28, raised while building this, are answered by
lost-conn/ofscp#49, which is merged (f8024c7). This implements it: the policy
covers push hosts (Q21; we do not have the separate allowlist it permits);
bounded best effort and eviction of the least recently subscribed (Q22);
re-checking at the send, the mode and the live connection included (Q23); a
preview of at most 120 code points (ours is 120 UTF-16 code units, which is
within that) and HTML without its markup (Q24); `404` when push is off, and a
remote author's full actor in the title (Q25); a subscription ends with its
device key (Q28). Its rule for guests who claim or merge an account has
nothing to apply to: re-ofscp has no guest claim or merge yet, and whoever
adds them must re-key `PushSubscription.owner`.

Not implemented yet: with push off, every request gets `404` unverified. Here
a signed request is verified first, so a bad signature or a denied signer gets
that error.

### Secrecy

Endpoints are capability URLs. They and subscriptions' keys are in no log,
error, `Debug` output or database index. The outbound client strips URLs
from its network errors, and push code logs only an error's kind and a
subscription's id. `ofscp-core`'s subscribe and unsubscribe requests hide
them from `Debug`.

## What this does not do

- **It is best effort.** What is queued or being sent when the process
  crashes is lost. A graceful shutdown waits for the queue after the
  feed's own drain, until 9 s after the signal (0020), and logs how many pushes it gives up. Their feed entries
  are stored all the same.
- **A push service cannot be asked back for what it has taken.** A push it
  holds for a browser that is offline (up to 24 hours) is shown even if the
  message is deleted, the user loses access or the endpoint is rebound
  meanwhile. So is one whose request was under way at that moment (the checks
  precede it: they take at most 2 s, and the request 5 s).
  The spec has no revocation; the preview is what was readable when checked.
- **Pushes may repeat:** an attempt whose answer is lost is tried again. The
  `tag` collapses them.
- **Pushes may be reordered** across a user's subscriptions, never for one
  subscription within this process.
- The queue, the rates and the per-user subscribe lock are per process, as
  elsewhere in this server: one process serves one database.
