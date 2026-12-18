# re-ofscp: guidance for agents

re-ofscp is an **enterprise-grade OFSCP provider** written in Rust. It is hosted on jkbase, uses rhypedb as its database, and has a rinch web admin console for user management. It is a from-scratch implementation. It is *not* a port of Forumall.

## Read before you touch

- `docs/spec-and-oracle.md`: before building against the spec or when a protocol question is open. The spec is `~/dev/ofscp` (build against its `main`); Forumall (`~/dev/forumall`) is a reference, not a template. **If the spec plus Forumall don't answer it, ask the OFSCP oracle** (a Claude session in `~/dev/ofscp`; the doc says how to find and brief it). Where the spec is ambiguous choose the conservative, interoperable reading. Never diverge silently: write the choice in `docs/decisions/` and propose a spec PR.
- `docs/security-requirements.md`: before auth, signing, replay store, outbound requests, federation, contacts, group membership/joins, read access, notifications, DMs or rendering. Nine rules, cited by number in code.
- `docs/platform-facts.md`: before deployment, database, admin-web or dependency-pin changes (jkbase, rhypedb, rinch, pinning).
- `docs/admin-console.md`: before admin accounts, sessions or `/api/admin/*`. Admins are a separate identity system (own `Admin` type, own sign-ins), never OFSCP actors; every action goes through `/api/admin/*` and the audit log.
- `docs/ci.md`: before changing workflows, branch protection or promotion, or before a deploy (nightly rules).
- `docs/decisions/`: one file per design decision; read the one for your area.

## Layout

- `crates/re-ofscp-server`: the provider. `lib.rs` holds the router and everything testable; `main.rs` only wires config, logging and shutdown. The binary is `re-ofscp`.
- `crates/ofscp-core`: shared protocol core (actors, authorities, auth/discovery payloads, `dmId`, byte-exact signing). **No I/O, no tokio, no clock reads (pass time in), wasm-safe.** Its public API is published (Postrinch pins it). Anything needing server state stays in the server.
- `crates/re-ofscp-types`: wire types shared with the admin UI (admin API, federation policy, `Health`; re-exports `ofscp-core`'s modules). **No I/O, no tokio** (it compiles for wasm32).
- `admin-web`: the rinch admin UI, **not** a root-workspace member; built with `trunk`.
- `schema.rhype`: the rhypedb schema, applied by jkbase on deploy (exempt from the 700-line limit); `crates/re-ofscp-server/tests/scaffold.rs` parses it.
- **Data layer** (`crates/re-ofscp-server/src/db/`, decision 0003): build every query with `db::Ql`, which takes only static text plus escaped typed literals. **Never format runtime values into query text any other way.**

## Build and test

- `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`; admin-web also `trunk build`. No `unwrap`/`expect` outside tests and startup. Errors are RFC 7807 problem+json (§2.6).
- Integration tests need the real `rhypedb-server` at the pinned commit: `export RHYPEDB_SERVER_BIN=$(scripts/install-rhypedb.sh)` once. Tests fail, not skip, without it.
- Doctests are not run by CI: run `cargo test --doc` if you touch one.
- Toolchain 1.99.0, pinned to match rinch. rinch and rhypedb are git deps pinned to exact commits: bump them deliberately, in their own PRs. Load the `rinch:rinch` skill before writing admin-web code.
- Validate real responses against the spec's JSON Schemas from the sibling `../ofscp` checkout (CI clones `lost-conn/ofscp` beside the repo). Reproduce the signing, WebSocket-auth and `dmId` vectors byte-for-byte.
- **`CONFORMANCE.md`** maps every §12 spec item to status and evidence. **Every PR keeps it true:** a change that finishes, starts or breaks a §12 item updates that row in the same PR (`crates/re-ofscp-server/tests/conformance_doc.rs` fails on a missing or stale row or missing evidence). When the spec adds or rewords a §12 item, update the file. Change only the row, never stored counts; print counts with `cargo test -p re-ofscp-server --test conformance_doc -- --exact print_summary --nocapture`.
- Operations: structured JSON logs (`tracing`), `/api/health`, graceful shutdown, rate limits on auth and federation ingest, an audit log for admin actions, deliberate rhypedb migrations.

## Workflow and CI

- Branch, then open PRs to `develop` (the default branch), never `main`. Merge your own PR once reviewed and green on the per-PR tier. Nobody pushes to `main` or `develop` directly; `main` moves only by `scripts/promote.sh`, which fast-forwards it to a `develop` commit whose `landing` status is green.
- **Per PR** (about 6–12 min): fmt, clippy, wasm32 checks, landing-status and no-clang checks, all unit, conformance and integration tests (`scripts/ci-test.sh per-pr`), and the admin-web job. The two jobs `server (fmt, clippy, test)` and `admin-web (fmt, clippy, test, trunk build)` are `develop`'s required checks.
- **Per landing** (every push to `develop`): the full suite (`scripts/ci-test.sh landing`, adds the sampled stall suites, about 9 min). Runs queue, never cancel. The `landing gate` job posts commit status `landing`. No job may be named `landing`; treat any workflow change touching `landing` as a blocker.
- **Per release (nightly):** `.github/workflows/nightly.yml` runs the long sharded stall tables. A deploy needs the latest nightly green on the shipped commit (or an earlier one with no server change since) (`gh run list --workflow nightly.yml --limit 3`).
- The **master session** watches landing runs, promotes green commits (daily at least, and before every deploy), deploys from `main`, and reverts a red `develop` merge. Details: `docs/ci.md`.
