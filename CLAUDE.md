# re-ofscp: guidance for agents

re-ofscp is an **enterprise-grade OFSCP provider** written in Rust. It is hosted on jkbase, uses rhypedb as its database, and has a rinch web admin console for user management. It is a from-scratch implementation. It is *not* a port of Forumall.

## Sources of truth

- **The spec:** `~/dev/ofscp`, upstream at `lost-conn/ofscp`. Read `docs/ofscp_spec.md`. The JSON Schemas are in `schemas/v0.1`, and the samples and signing vectors are in `tests/`.
  - **Spec `main` now includes the Forumall-settled behaviour and the v0.1 gap fixes.** These PRs are all merged (as of 2026-11-23), so build against `main`:
    - [lost-conn/ofscp#11](https://github.com/lost-conn/ofscp/pull/11) covers what Forumall already settled: identifier forms, handle grammar, CORS, the replay store, device-key endpoints, paging, "losing access", the effective-read-access rule, and tiers.
    - [lost-conn/ofscp#12](https://github.com/lost-conn/ofscp/pull/12): security hardening (contacts accept, replay store, outbound SSRF rules).
    - [lost-conn/ofscp#13](https://github.com/lost-conn/ofscp/pull/13): notifications, mentions, Web Push, nicknames, guest upgrade.
    - [lost-conn/ofscp#14](https://github.com/lost-conn/ofscp/pull/14): private groups are invite-only, and read markers use message ids.
    - [lost-conn/ofscp#15](https://github.com/lost-conn/ofscp/pull/15): DMs across devices (`to`, conversation pointers).
    - [lost-conn/ofscp#16](https://github.com/lost-conn/ofscp/pull/16): read-marker and conversation-pointer hardening; canonical actors and provider authorities on everything received.
    - [lost-conn/ofscp#17](https://github.com/lost-conn/ofscp/pull/17): the `errorCode` registry, `type` = `https://{authority}/problems/{errorCode}`, nonce retention (timestamp + skew), and the replay-store restart warm-up.
    - Still open: [lost-conn/ofscp#10](https://github.com/lost-conn/ofscp/pull/10) (actor identity is `(handle, domain)`). We implement it regardless; see security requirement 1.
  - Where the spec is still ambiguous, choose the conservative, interoperable reading. Write the choice down in `docs/decisions/`, and propose a spec PR rather than diverging silently.
- **Reference implementation:** Forumall, at `~/dev/forumall` (a worktree is at `~/dev/forumall-wt`), upstream `lost-conn/forumall`. It's in Bun/TypeScript. Use it to check wire behaviour and to interoperate-test against. It's a reference, not a template, and it has known bugs; see the security list below.

## Protocol questions: ask the OFSCP oracle

A separate Claude session, the **OFSCP oracle**, owns the OFSCP spec. It always works in `~/dev/ofscp`. It audited the spec and Forumall, and it authors the spec PRs. The oracle is replaced by a fresh session from time to time (it hands off through a note in its own memory), so it has no fixed session id. **The premise:** if you can't work out how to behave from the spec text (and checking against Forumall), the spec has a gap. The fix belongs in the spec, not in a private guess.

**When to ask:** whenever a protocol or interoperability question isn't answered unambiguously by the spec plus the open spec PRs. Examples: a field shape, an ordering, an error code, what a remote provider will send or expect, how two rules interact, or behaviour where Forumall and the spec disagree. Don't ask about Rust, rhypedb, rinch, jkbase or this server's internal design. Those are yours.

**How:** find the oracle's current session, then message it.
- **Find it:** call `mcp__ccd_session_mgmt__list_sessions` with a modest limit (about 20). Archived sessions are left out by default; don't pass `include_archived`.
  1. Prefer a session whose `cwd` is exactly `/home/joe/dev/ofscp` and whose title contains "OFSCP oracle". If several match, take the most recently active.
  2. Failing that, any session whose `cwd` is exactly `/home/joe/dev/ofscp`, again the most recently active. (Don't filter on `startedBy`: the oracle is often started by the previous oracle, so it has one too.)
  3. Don't pick a session in a worktree under `~/dev/ofscp` (for example `.claude/worktrees/...`). Those are short-lived spec-PR workers, not the oracle.
  4. If nothing matches, raise the limit and try once more.
- **Idle is fine:** the oracle usually shows `isRunning: false` between questions. A non-archived match is the oracle whether or not it is running; message it anyway.
- **Message it:** use `SendMessage` with `to` set to its `local_…` id, or `send_message` with that `session_id`.
- **If no non-archived session matches,** ask Joe to start one or to relay. Don't unarchive an old session.

Each question should include:
1. the spec section(s) and the exact text you're unsure about;
2. the concrete case: request/response or event, actors, providers;
3. what you would do if you had to decide now, and why.

**What comes back** is one of these:
- **A citation:** the spec already answers it, and you get the section.
- **A spec change:** a new spec PR, or a comment on an open one, with the answer you should implement now.
- **"Needs Joe and Seth":** a genuine design decision. Implement your proposed default behind a clearly named seam, record it in `docs/decisions/`, and move on.

**Don't block on the answer.** Keep working on other parts while you wait. **Never** treat an oracle answer as final until it is in the spec or an open spec PR. Note the PR number in code comments where the behaviour depends on it.

## Layout

- `crates/re-ofscp-server` is the provider. `lib.rs` holds the router and everything testable; `main.rs` only wires config, logging and shutdown. The binary is `re-ofscp`, and jkbase's Rust buildpack launches it.
- `crates/ofscp-core` is the shared OFSCP protocol core: actors and authorities, auth/device-key and discovery payloads, `dmId`, and the byte-exact signing primitives. Postrinch's OFSCP client pins it as a git dependency, so treat its public API as published. **No I/O, no tokio, no clock reads (pass time in), wasm-safe.** Pure protocol code goes here; anything needing server state (replay store, clock, key lookup, policy) stays in the server. See `docs/decisions/0011-ofscp-core.md`.
- `crates/re-ofscp-types` holds the re-ofscp-specific wire types shared with the admin UI (admin API, federation policy, `Health`), and re-exports `ofscp-core`'s modules at their old paths. **It must have no I/O and no tokio**, because it also compiles for `wasm32-unknown-unknown`.
- `admin-web` is the rinch admin UI. It is **not** a root-workspace member: it has its own empty `[workspace]` and is built with `trunk`. jkbase builds it with `context = "."` so it can path-depend on `crates/re-ofscp-types`. It is served at `/` on its own host (`[sites.admin] domain`, `public_url = "/"`), which the server also confines to `/api/admin` (`ADMIN_BASE_URL`; docs/decisions/0029 *Hosts*).
- `schema.rhype` is the rhypedb schema; jkbase applies it on deploy. `tests/scaffold.rs` parses it with rhypedb's own parser, so a bad schema fails CI rather than the deploy.
- **Data layer:** `crates/re-ofscp-server/src/db/` (see `docs/decisions/0003-data-layer.md`). Build every query with `db::Ql`, which only takes static text plus escaped typed literals. **Never format runtime values into query text by any other means.**
- **Integration tests need the real `rhypedb-server`** at the pinned commit. Run `export RHYPEDB_SERVER_BIN=$(scripts/install-rhypedb.sh)` once; tests fail, not skip, without it.

## Platform facts (verified while scaffolding)

- **jkbase:**
  - Rust is a first-class server language. The buildpack runs `cargo build --release` and launches the workspace's single binary.
  - `[database]` provisions a managed rhypedb that the app reaches on **loopback**: `127.0.0.1:4201` for the binary protocol (`rhypedb-client`) and `127.0.0.1:4200` for HTTP. Backups and admin tokens are host-managed, so you never handle `RHYPEDB_ADMIN_TOKEN`.
  - The runtime clears the environment, so every env var the server reads is a `jkbase secret`.
  - `DOMAIN` is load-bearing: it must equal the public host, because OFSCP signatures bind the authority (§4.4.2).
  - The design docs are in `~/dev/jkbase/docs`, especially `managed-rhypedb-design.md` and `trunk-static-buildpack-design.md`.
  - **Unverified:** whether the jkbase builder honours `rust-toolchain.toml` (1.99.0 plus the wasm target). Check this on the first deploy.
- **rhypedb:**
  - The client is `rhypedb-client`, with the `async` feature giving `AsyncClient`. It speaks the binary protocol over TCP, and subscriptions are binary-TCP only.
  - Docs are in `~/dev/rhypedb/docs/src`: `schema.md`, `queries.md` and `migrations.md`.
  - `rhypedb-embed` runs an embedded engine. Consider it for fast integration tests, but it pulls in the heavy engine, so keep it a dev-dependency.
  - The relationship directives are `@inverse`, `@on_delete(remove|cascade|deny)`, `@unique` and `@indexed`.
- **rinch:**
  - **Load the `rinch:rinch` skill before writing any admin-web code.**
  - Use `rsx!` only, and wrap every `.get()` in `{|| …}`. Signals are `Copy`. For the web pattern, see `rinch-web::mount` and `~/dev/rinch/examples/ui-zoo-web`.
- **Pinning:** rinch and rhypedb are git dependencies pinned to exact commits, in `Cargo.toml` and `admin-web/Cargo.toml`. Bump them deliberately, in their own PRs. The toolchain is pinned to match rinch (1.99.0).

## Quality bar ("enterprise")

- **Checks:**
  - `cargo fmt`, `cargo clippy --all-targets -- -D warnings` and `cargo test` must pass. CI runs them plus `trunk build`.
  - No `unwrap`/`expect` outside tests and startup.
  - `schema.rhype` is exempt from the ~700-line source-file limit (Joe, 2026-12-08). The pinned rhypedb takes one `--schema` file with no include, and jkbase's `[database] schema` is one path (decision 0003). Keep it organized by its `// ---- Section ----` headings.
  - Errors are RFC 7807 problem+json (§2.6).
- **Conformance:**
  - Validate real responses against the spec's own JSON Schemas, referenced from the sibling `../ofscp` checkout. CI should clone `lost-conn/ofscp` beside the repo, as Forumall's CI does.
  - Reproduce the signing, WebSocket-auth and `dmId` vectors byte-for-byte.
  - `CONFORMANCE.md` maps every item of the spec's §12 checklist to its status and evidence. **Every PR keeps it true:** a change that finishes, starts or breaks a §12 item updates that row in the same PR. `crates/re-ofscp-server/tests/conformance_doc.rs` fails when a §12 item has no row, a row's text no longer matches the spec, or cited evidence is missing. When the spec adds or rewords an item, update the file. Change only the row: the file stores no counts, since two PRs that each move a row would merge cleanly and leave stored counts wrong. To quote counts (in a PR or a report), print them with `cargo test -p re-ofscp-server --test conformance_doc -- --exact print_summary --nocapture`.
- **Operations:**
  - Structured JSON logs (`tracing`), `/api/health`, graceful shutdown, and rate limits on auth and federation ingest.
  - An audit log for admin actions.
  - Design schema migrations deliberately, using rhypedb's migrations.
- **Admin console:**
  - **Admins have their own sign-ins (decided).**
    - Admin accounts are a separate identity system from OFSCP users. They are not actors, are never federated, and never sign OFSCP requests.
    - Store them as their own type in `schema.rhype` (e.g. `Admin`), not as a flag on `User`.
    - An admin managing OFSCP users does not need, and should not use, an OFSCP account.
    - Suggested defaults, to confirm while building:
      - Argon2id password hashing.
      - A server-side session (an HttpOnly, Secure, SameSite=Strict `__Host-` cookie on the console's own host, `ADMIN_BASE_URL`), with CSRF protection on mutations. See `docs/decisions/0005-admin.md` and 0029 *Hosts*.
      - TOTP or WebAuthn second factor.
      - Login rate-limiting and lockout.
      - A bootstrap path for the first admin (e.g. a one-time setup token from a jkbase secret).
  - Role-based access *among admins* (e.g. owner / operator / read-only), distinct from OFSCP group roles.
  - Every admin action goes through the server's admin API (`/api/admin/*`), authenticated by the admin session, never by OFSCP signatures, and is recorded in an audit log naming the admin.

## Security requirements (learned from auditing the spec and Forumall)

Each of these was a real bug, or a gap a by-the-letter implementation would ship:

1. **Actor identity is `(handle, domain)`.** Never reduce `alice@remote` to a local `alice` for any lookup, authorization or storage decision (lost-conn/ofscp#10). Local-account endpoints reject remote signers.
2. **Replay store:**
   - Use one provider-wide store across all signed routes *and* the WebSocket handshake.
   - Namespace it by signer kind.
   - Record a nonce only **after** the signature verifies, atomically.
   - Bound the store, and fail closed with 503 when it's full.
3. **Outbound requests** (SSRF): every fetch to a host named by someone else must be https only, and every resolved address must be public. Don't follow redirects. Use timeouts and response-size caps, and rate-limit key re-fetches. This covers keys, discovery, peer lists, webhooks, push and DM forwarding.
4. **Federated contact `accept`** is valid only when `to` holds an *outgoing* pending request.
5. **Effective read access** is the stricter of the group tier and the channel tier, narrowed by `view`. Apply it on *every* surface: list, GET, history, replies, live subscribe, follows, discovery samples and notifications. Re-check it continuously, and end subscriptions with `unsubscribed {reason:"access_revoked"}`.
6. **Private groups are invite-only**, whatever their `joinPolicy`.
7. **Notifications never disclose** a message to someone who can't read the channel. That includes push previews.
8. **Article HTML** must be sanitized, or rendered only through a safe Markdown subset, by every client. Treat remote media URLs as untrusted.
9. **DMs need blocking and consent.** Spec v0.1 has neither, so design them here and propose them upstream.

## Workflow

- Work on a branch and open PRs to `develop` (the default branch), never to `main`. Merge your own PR into `develop` once it is reviewed and green on the per-PR tier. Nobody pushes to `main` or `develop` directly; `main` moves only by promotion (see "CI").
- When the work exposes a spec gap, open a spec PR on `lost-conn/ofscp` from the `joeleaver/ofscp` fork. You only have read access upstream.

## CI

Work lands on `develop`, and only commits whose full suite passed are promoted to `main` (`~/.claude/rules/batched-ci.md`). `.github/workflows/ci.yml` runs two jobs, `server (fmt, clippy, test)` and `admin-web (fmt, clippy, test, trunk build)`, in one of two tiers:

- **Per PR** (pull requests to `develop`, roughly 6–12 minutes): everything except the sampled stall suites. That is fmt, clippy, the wasm32 check and clippy of `ofscp-core` and `re-ofscp-types`, `scripts/check-landing-status.sh`, `scripts/check-builds-without-clang.sh` (jkbase's build image has gcc but no clang, so aws-lc-sys must build without clang, libclang or bindgen), every unit, conformance and integration test against a built rhypedb (`scripts/ci-test.sh per-pr`), and the whole admin-web job. The two job names are `develop`'s required checks, so a PR merges on them.
- **Per landing** (every push to `develop`): the same jobs with the full suite (`scripts/ci-test.sh landing`), which adds `tests/protocol_one_stall.rs` and `tests/protocol_two_stalls.rs`, the sampled model checks of the membership protocol (decision 0020, about 9 minutes of run time). A newer push never cancels a run in progress: it waits as the one pending run (a still newer push replaces it), so every run finishes and the next covers all merges since. (Cancelling starved `develop` of a `landing` status while merges kept coming.) When both jobs succeed, the `landing gate` job posts the commit status **`landing`** = success on that `develop` commit; otherwise it posts failure. A cancelled run posts nothing.
- **Per release (nightly):** `.github/workflows/nightly.yml` runs the long by-name tables of the stall suites (`#[ignore = "long: run by name"]`: the exhaustive table of one operation in the gap and the wide samples), every night on `develop` and on demand (`gh workflow run nightly.yml --ref <branch>`). Each table is split into disjoint shards that together cover every run, one job per shard (`PROTOCOL_SHARD=<index>/<count>`; 16 jobs, each expected to take about an hour of test time; the counts and how they were sized are in the workflow). Unsharded, the tables do not fit GitHub's 6-hour job limit: a job's time grows faster than its runs, because rows accumulate in its database and rhypedb intersects two indexed equalities (e.g. `.owner == X && .status == "active"`) by reading both whole. A deploy waits for the latest nightly to have passed on the commit it ships, or on an earlier one with no server change since; a red nightly is handled like a red `develop` (find the breaking merge, revert it through a PR, send the failure to its author). The master session reads the latest run before each deploy (`gh run list --workflow nightly.yml --limit 3`). One test can still be run by hand: `cargo test --test protocol_one_stall -- --ignored --exact <name>`, or one shard of it with `PROTOCOL_SHARD=2/7` set.
- **Not covered by CI:** doctests. If you touch one, run `cargo test --doc` locally.

**Protections** (enforced for admins too):
- `develop` takes changes only through pull requests whose two per-PR checks passed (pinned to the GitHub Actions app). No direct push, no force push, not even for a revert.
- `main` requires the `landing` status from the GitHub Actions app and refuses force pushes, so it only fast-forwards to a commit the landing run passed. Only the landing gate posts `landing`: no job anywhere may be named `landing`, and `scripts/check-landing-status.sh` (run per PR) fails if one is, so no PR head carries it by accident. **Limit:** a pull request runs its own copy of the workflows, and any workflow's token can post a status, so a PR that edits a workflow to post `landing` would get it on its head, and GitHub would then accept a push of that head to `main`. Review is what stops that: treat any workflow change that touches `landing` as a blocker unless it is this setup's own. `scripts/promote.sh` also refuses any commit that is not on `develop`. Never push to `main` except through it.
- A pull request to `main` (the urgent-fix path of `batched-ci.md`, item 5) runs the full suite, but it cannot carry `landing`, so merging one needs Joe to lift `main`'s protection. Prefer landing the fix on `develop` and promoting.

**Promotion** fast-forwards `main` to a `develop` commit with `landing` green: `scripts/promote.sh [<sha>]` (default: the tip of `develop`). It checks that the commit is on `develop`, that its `landing` status is success from GitHub Actions, and that `main` fast-forwards to it, then runs `git push origin <sha>:refs/heads/main`. GitHub enforces the same rules on its side. Promotion does not deploy.

**Who does what:**
- Authors merge their PRs into `develop`; their CI watch ends there (`~/.claude/rules/ci-watching.md`).
- The **master session** watches each landing run on `develop`, promotes green commits (at least daily while work lands, and before every deploy), and deploys from `main`. When `develop` goes red, it reverts the breaking merge through a PR and sends the failure to its author (`batched-ci.md`, item 4).
- Global rules: `~/.claude/rules/git-autonomy.md`, `batched-ci.md`, `ci-watching.md`.
