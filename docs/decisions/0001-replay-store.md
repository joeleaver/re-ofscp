# 0001: Replay store: expiry, quotas and warm-up after a restart

- **Status:** accepted
- **Date:** 2026-11-23; revised 2026-11-25 (private-section suffixes no
  longer form separate groups; confirmed by Joe)
- **Spec:** §4.5 "Replay store (Normative)" and "Restarts", §7.1,
  §8 "Replay prevention". The restart and retention rules arrived in
  [lost-conn/ofscp#17](https://github.com/lost-conn/ofscp/pull/17) (merged).

## Context

§4.5 requires one replay store for the whole provider, covering every signed
surface:
- Entries are keyed by *(signer kind, key id, nonce)*.
- A nonce is recorded only after its signature verifies, by an atomic
  re-check and insert.
- Each nonce is kept until its `X-OFSCP-Timestamp` plus the skew window has
  passed.
- The store is bounded and fails closed with `503` when full.
- A store that doesn't persist must refuse signatures timestamped before
  `T0 + skew` (where `T0` is when the store began), with `503` and
  `Retry-After`. The WebSocket `authenticate` handshake is exempt.

## Decision

- **Implementation:** `crates/re-ofscp-server/src/replay/`. A `HashMap` of
  entries plus a min-heap of expiries, behind one `Mutex`, so re-checking and
  recording a nonce is a single atomic step. Key ids and nonces longer than
  256 bytes are refused at step 1.
- **Exact expiry:** a nonce expires at `signed_at + skew + 1`, one second
  after its timestamp stops being acceptable (step 3 accepts
  `now ≤ signed_at + skew`). An earlier flat rule, "600 s after receipt",
  dropped the nonce in the very second a timestamp 300 s ahead was still
  valid. The independent review found that bug, and a test now pins the
  boundary.
- **Pools:** local signers (actors of this provider) and remote signers fill
  two separate pools, `REPLAY_LOCAL_TOTAL` and `REPLAY_REMOTE_TOTAL` (default
  250 000 each). A full pool answers `503` with `Retry-After` (time until
  that pool's earliest expiry), but only for its own side, so remote traffic
  can never lock out local users, or vice versa. Nothing is evicted early.
- **Quotas:** each signer may hold `REPLAY_PER_SIGNER` live nonces (default
  6 000, about 10 signed requests/s sustained). Remote signers are also
  grouped by **registrable domain**, using the **ICANN section** of the
  Public Suffix List with the port ignored and IP literals grouped by
  address. Each group may hold
  `REPLAY_PER_REMOTE_DOMAIN` (default 25 000). Over a quota, that signer or
  group gets `429 too_many_requests`, and `Retry-After` points to the latest
  of the earliest expiries among the quotas that refused.
  - Without registrable-domain grouping, one provider could use
    `a.evil.example`, `b.evil.example:8443` and so on as unlimited separate
    domains.
  - **Private-section suffixes do not make separate domains (revised
    2026-11-25, confirmed by Joe).** The PSL's private section lists
    suffixes such as `github.io`, `duckdns.org`, `workers.dev` and
    `vercel.app`, under which anyone gets names for free. An earlier
    revision read them as public suffixes, so `alice.github.io` and
    `bob.github.io` were separate groups, and about ten free names (each
    serving valid keys and signing validly) could fill the remote pool.
    We now ignore the private section, so all of `*.github.io` is the one
    group `github.io`, and filling the pool takes about ten separately
    registered ICANN domains. The same grouping is used by the remote key
    resolver's budgets and tables and by the outbound per-target cap
    (0006, "Target groups"), so one rule holds everywhere.
    - *Cost:* independent OFSCP providers hosted under one shared suffix
      (two providers at `a.github.io` and `b.github.io`, or on
      `*.workers.dev`) now share one quota of 25 000 live nonces: at least
      about 40 signed requests a second sustained across all of them (about
      80 with accurate clocks, more if theirs run behind: a nonce is kept
      until its timestamp plus the skew window). If one of them is abusive,
      the others get `429`s with it. A provider that needs its own quota
      needs its own registered domain, which any real deployment has anyway
      (`DOMAIN` must be its stable public host).
    - Even with the quota filled, the pools keep local users unaffected.
  - Filling the local pool takes about 40 local accounts at full rate. The
    defence there is rate-limited account creation, which is a requirement
    for the accounts PR.
- **Warm-up:** a store that began during second `T0` refuses signed HTTP
  requests timestamped **at or before** `T0 + skew`, with
  `503 service_unavailable` and `Retry-After`. "At" matters: a predecessor
  running in that same second accepted timestamps that also floor to
  `T0 + 300`. The WebSocket handshake is exempt, and is
  recorded by its own `record_handshake`, so the exemption can't be applied
  to a request by accident.
- **Order: capacity is checked just before verification.** §4.5 settles
  steps 1–7, and §4.5 *Restarts* puts the warm-up "after steps 1–5 and the
  federation deny check (§8 *Authorization*), at the start of step 6".
  §4.5 *Replay store capacity* (lost-conn/ofscp#49, merged as f8024c7) puts
  the refusal by a full store, or by a quota, right after that. So, for
  signed HTTP requests:
  1. Steps 1–5, with step 4 only checking freshness and replay
     (`check_unseen`), and the digest at step 5.
  2. The §8 deny check (`403`), and a permitted provider's `401` (0021).
     These are answered without verification, so they are answered even
     when the store is full.
  3. The restart warm-up, then the pools and quotas (`check`), before any
     key is looked up. A full store fails closed with `503` without an
     outbound fetch.
  4. Steps 6 and 7, then `record`, which re-checks everything atomically.
     It can still find no room, and then answers as `check` would: `503`
     for a full pool, `429` for a quota.

  The WebSocket handshake is checked the same way without a digest step,
  the warm-up or this capacity check: §4.5 *Replay store*
  (lost-conn/ofscp#49) says its challenge nonce protects it, that a full
  store or a quota does not affect it (the record is skipped), and that a
  recorded handshake counts toward no quota. We still record it, atomically
  after the signature verified (`record_handshake`), under the same keys.
  As no quota bounds them, recorded handshakes have a part of their own,
  `REPLAY_HANDSHAKES` (default 50 000), beside the pools: counted in a pool,
  one signer's handshakes could fill it for everyone. When that part is full
  the record is skipped, never an entry evicted. A full pool skips nothing:
  a recorded handshake takes no room in it, and that part alone bounds them.

  The first two points below are §4.5's, and the third its rule for quotas:
  - **A full pool is `503`**, even for a signer who is also over a quota
    (§4.5 *Replay store capacity*). `429`, with
    `Retry-After`, is only for our own per-signer and per-remote-domain
    quotas, while the pool has room.
  - **The re-check after verification can answer either**, by the same rule,
    after the `401` for a nonce recorded meanwhile.
  - **Only recorded entries count**, and recording follows step 7, so
    forged requests cannot use up the share of the signer they claim.
  - *Cost:* an over-quota request's body is now read (at most 30 s and the
    signed-body limit) before it is refused. Anyone could already cause that
    by claiming a signer who is under quota. A full pool likewise now reads
    the body, under the same cap and timeout, before refusing; until this
    order it refused every signer without reading one.
  - `tests/replay_order.rs` pins the order.
- **Cheap checks first:** steps 1–4 (headers, host, timestamp, replay) run
  before the body is read (`Verifier::precheck`, then `complete`), so a
  request that fails them costs no buffering. A signed body must arrive
  within 30 s (`408 request_timeout` otherwise).
- **One clock that never runs backwards:** the store keeps a high-water
  mark of every "now" it has been given, and makes each decision under its
  lock with `max(now, high_water)`: sweeping, a freshness re-check
  (`signed_at + skew ≥ now`, else `401`) and recording. `complete` also
  hands the store a fresh clock reading rather than the precheck's.
  - **Why:** two reviews found variants of the same race. A copy of a
    request with an older clock reading (from before its body arrived, or
    read just before it queued for the lock) could sweep less than a fresher
    caller already had. It would then miss its sibling's expired entry and
    record the same nonce a second time. An NTP step backwards had the same
    effect.
  - **Tests:** `slow_copy_cannot_record_with_a_stale_clock`,
    `a_stale_reading_cannot_resurrect_a_swept_nonce` and
    `a_wall_clock_stepped_back_does_not_reopen_nonces`.
  - **Cost:** if the wall clock jumps *forward* (an NTP step, or a VM
    resuming) and is then corrected, the store's clock stays ahead. Until
    real time catches up, every signed request timestamped before the
    store's clock minus the skew gets `401` Expired. That fails closed, but
    it's an outage, so the store logs a `WARN` once per episode when a
    reading is more than 5 s behind, and an `INFO` when the clock catches
    up. An independent review ran a fuzz test (600 000 random check/record
    operations, with the clock jumping ±650 s) and found no double accept.
- **Host check:** step 2 compares the request's `Host` (never a forwarding
  header) with `DOMAIN`. The spec requires it, but security doesn't depend
  on it, because the canonical string always uses `DOMAIN`. It does assume
  jkbase's proxy passes `Host` through unchanged. **Check this on the first
  deploy:** if every signed request gets `401` with "request authority does
  not match", that's the cause.

## Persistence (the ledger)

The spec says a provider SHOULD persist the store, and we do
(`replay/ledger.rs`, `ReplayNonce` in `schema.rhype`).

- **Write before accepting:** after the in-memory store records a nonce,
  it is written to rhypedb under a `@unique` key, SHA-256 over
  (kind, key-id length, key id, nonce), *before* the request is accepted.
  - A duplicate in the ledger is a replay (`401`).
  - An unreachable ledger fails closed with `503` and `Retry-After: 2`. The
    in-memory entry stays, so the nonce is burned either way, and the client
    re-signs.
- **Startup:** `AppState::restore_replay` reloads every live nonce, in
  pages, and only then ends the warm-up.
  `AppState::restore_replay_until_loaded` retries it until the ledger can
  be read (waits of 100 ms doubling to 2 s). Serving waits for it, and for
  the federation policy load beside it, for up to 30 s in all, then starts
  in warm-up while the retries go on, and the warm-up ends as soon as a
  load succeeds. Ending it late is safe: until then every signed request
  the warm-up let through was recorded in memory, and `restore` keeps
  those entries. The ledger purge (`AppState::maintain_replay`) starts only
  after the restore: the load reads pages by offset, and rows deleted
  meanwhile would shift the pages and skip a live nonce. (The `@unique`
  key would still refuse its replay, but the memory store should hold it.)
  A ledger that persists nothing (`NotPersistent`) is not retried, and its
  warm-up runs its course.
  - **Why (revised 2026-11-27):** the first version tried once. On jkbase
    the managed rhypedb starts beside the app and listens about a second
    after it, so that one attempt was always refused (`Connection refused`
    in the startup log), and every production restart (seen at v7 and v15)
    gave a full skew window, about 5 minutes, of `503`s on signed requests.
    `tests/replay_restart.rs` pins the retry: a provider started while
    the database is down serves signed requests once the database is up,
    and one without a ledger still warms up.
- **Cleanup:** a background task purges expired rows every 60 s, in
  bounded batches (1 000 rows per statement, at most 100 statements per
  run).
- **Purge by the store's clock, and save that clock first.** The purge uses
  the store's never-decreasing clock, and writes it to a `ReplayClock` row
  before deleting anything. At startup, `restore_replay` raises the new
  store's clock to the saved one before restoring.
  - **Why:** without this, a forward clock jump, then a purge, then a
    correction and a restart would bring back a nonce the purge had already
    deleted. The independent review confirmed that sequence, and
    `forward_clock_step_purge_then_restart_still_refuses_the_replay` pins it.
- **Expired rows are replaced.** A nonce reused after its window (§4.5
  allows this) can hit a stale row that hasn't been purged yet.
  - **How** (superseded by decision 0012, which replaced an in-place
    guarded overwrite): the clock is persisted to at least the store clock,
    the expired row is deleted by id, and a new row is created under the
    same `@unique` key. Losing the row to a crash in between is harmless,
    as for a purge: the persisted clock keeps the old use expired, and the
    new use is not accepted until its row exists.
  - **Which clock:** expiries are judged by the store's clock (what
    `record` returns), not a raw wall-clock reading.
- **The clock only goes up.** Each persisted value is a new `ReplayClock`
  row, the clock is the highest, and only rows below it are pruned
  (decision 0012), so racing writers cannot lower it.
- **Rows are never updated** (decision 0012), so a purge's filter is exact
  and can never delete a row just made live. This replaced an in-process
  lock between purges and overwrites, after a review lost 5 of 900 rows by
  running 8 concurrent re-persists against a purge.

## Consequences

- **Normal restarts are invisible.** Once the ledger is reachable (within
  a second or two of startup on jkbase), nonces survive a restart and
  signed requests are served at once. The warm-up only lasts while the
  ledger can't be read, and never beyond one skew window.
- **Each signed request costs one write.** That's a rhypedb write on
  loopback, done after verification, so only authenticated requests pay it.
- **Single instance assumed, but the ledger no longer depends on it.**
  The in-memory store is the first atomic step. Since decision 0012 the
  ledger's `@unique` create is atomic on its own, so two processes sharing
  the database (say, overlapping during a deploy) still record a given
  nonce once. A nonce reused with a different timestamp inside its window
  is caught across processes too, by the same key. What stays per process
  is the warm-up and the memory store's quotas.
