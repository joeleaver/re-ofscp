# Platform facts: jkbase, rhypedb, rinch, pinning, layout details

Read this before changing deployment, the database layer, admin-web, or dependency pins. Facts were verified while scaffolding.

## jkbase
- Rust is a first-class server language. The buildpack runs `cargo build --release` and launches the workspace's single binary.
- `[database]` provisions a managed rhypedb that the app reaches on **loopback**: `127.0.0.1:4201` for the binary protocol (`rhypedb-client`) and `127.0.0.1:4200` for HTTP. Backups and admin tokens are host-managed, so you never handle `RHYPEDB_ADMIN_TOKEN`.
- The runtime clears the environment, so every env var the server reads is a `jkbase secret`.
- `DOMAIN` is load-bearing: it must equal the public host, because OFSCP signatures bind the authority (§4.4.2).
- The design docs are in `~/dev/jkbase/docs`, especially `managed-rhypedb-design.md` and `trunk-static-buildpack-design.md`.
- **Unverified:** whether the jkbase builder honours `rust-toolchain.toml` (1.99.0 plus the wasm target). Check this on the first deploy.

## rhypedb
- The client is `rhypedb-client`, with the `async` feature giving `AsyncClient`. It speaks the binary protocol over TCP, and subscriptions are binary-TCP only.
- Docs are in `~/dev/rhypedb/docs/src`: `schema.md`, `queries.md` and `migrations.md`.
- `rhypedb-embed` runs an embedded engine. Consider it for fast integration tests, but it pulls in the heavy engine, so keep it a dev-dependency.
- The relationship directives are `@inverse`, `@on_delete(remove|cascade|deny)`, `@unique` and `@indexed`.
- The pinned rhypedb takes one `--schema` file with no include, and jkbase's `[database] schema` is one path (decision 0003), so `schema.rhype` is exempt from the ~700-line limit (Joe, 2026-12-08). Keep it organized by its `// ---- Section ----` headings. `tests/scaffold.rs` parses it with rhypedb's own parser, so a bad schema fails CI rather than the deploy.

## rinch
- **Load the `rinch:rinch` skill before writing any admin-web code.**
- Use `rsx!` only, and wrap every `.get()` in `{|| …}`. Signals are `Copy`. For the web pattern, see `rinch-web::mount` and `~/dev/rinch/examples/ui-zoo-web`.

## Pinning
rinch and rhypedb are git dependencies pinned to exact commits, in `Cargo.toml` and `admin-web/Cargo.toml`. Bump them deliberately, in their own PRs. The toolchain is pinned to match rinch (1.99.0).

## Layout details
- `crates/ofscp-core`: see `docs/decisions/0011-ofscp-core.md`. Postrinch's OFSCP client pins it as a git dependency, so treat its public API as published.
- `crates/re-ofscp-types` also re-exports `ofscp-core`'s modules at their old paths, and compiles for `wasm32-unknown-unknown`.
- `admin-web` has its own empty `[workspace]` and is built with `trunk`. jkbase builds it with `context = "."` so it can path-depend on `crates/re-ofscp-types`. It is served at `/` on its own host (`[sites.admin] domain`, `public_url = "/"`), which the server also confines to `/api/admin` (`ADMIN_BASE_URL`; docs/decisions/0029 *Hosts*).
- Data layer: `docs/decisions/0003-data-layer.md`.
