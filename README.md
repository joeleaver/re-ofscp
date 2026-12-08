# re-ofscp

An enterprise-grade server for the [Open Federated Social Communications Protocol (OFSCP)](https://github.com/lost-conn/ofscp), written in Rust.

- **Server:** Rust (axum + tokio), one binary: `re-ofscp`.
- **Database:** [rhypedb](https://github.com/joeleaver/rhypedb), an object database with first-class relationships. The schema is in [`schema.rhype`](schema.rhype).
- **Admin console:** a [rinch](https://github.com/joeleaver/rinch) web app for user management, compiled to WebAssembly with browser-native DOM.
- **Hosting:** [jkbase](https://github.com/joeleaver/jkbase). [`jkbase.toml`](jkbase.toml) deploys the server, a managed rhypedb, and the admin UI on its own host (`ADMIN_BASE_URL`; docs/decisions/0029 *Hosts*).

> **Status:** scaffold. The server answers `GET /api/health`. The protocol and the admin console are not built yet.

## Layout

| Path | What |
| --- | --- |
| `crates/re-ofscp-server` | The OFSCP provider: HTTP API, WebSocket and federation. Builds the `re-ofscp` binary. |
| `crates/ofscp-core` | The shared OFSCP protocol core: identifiers, auth and discovery payloads, `dmId`, request signing. No I/O, builds for wasm. Postrinch's OFSCP client pins it as a git dependency. |
| `crates/re-ofscp-types` | Wire types shared by the server and the admin UI: the admin API, the federation policy, health. Re-exports `ofscp-core`'s modules at their old paths. No I/O, so it also builds for wasm. |
| `admin-web` | The rinch admin UI, built with trunk. Admins sign in with their own accounts, separate from OFSCP users. It isn't a workspace member because it targets wasm32. |
| `schema.rhype` | The rhypedb schema, applied by jkbase on deploy. |
| `jkbase.toml` | The deployment manifest. |

## Develop

The toolchain is pinned in `rust-toolchain.toml` (Rust 1.99.0 with the wasm32 target).

```bash
# Server: build, lint, test
cargo build
cargo clippy --all-targets -- -D warnings
cargo test

# A local rhypedb (from a rhypedb checkout), loaded with this repo's schema
cargo run --release -p rhypedb-server -- --schema ../re-ofscp/schema.rhype --data-dir ./data

# Run the server against it
DOMAIN=localhost:8080 PROVIDER_SIGNING_KEY=$(openssl rand -base64 32) cargo run -p re-ofscp-server

# Admin UI (needs `cargo install trunk`)
cd admin-web && trunk serve
```

## Deploy

```bash
jkbase project create re-ofscp
jkbase secret set DOMAIN=<public host>
jkbase secret set PROVIDER_SIGNING_KEY=$(openssl rand -base64 32)
jkbase secret set VAPID_PRIVATE_KEY=$(openssl rand -base64 32)   # optional: Web Push
jkbase secret set SHARE_KNOWN_PROVIDERS=true                      # optional: share known providers
jkbase secret set MAIL_TRANSPORT=resend                           # optional: password recovery mail
jkbase secret set MAIL_FROM='re-ofscp <no-reply@m.jkbase.app>'
jkbase secret set RESEND_API_KEY=<key from Resend>
jkbase deploy
```

`DOMAIN` must be the public host that clients use, because OFSCP signatures bind to it (§4.4.2).
`PROVIDER_SIGNING_KEY` is the provider's Ed25519 seed; discovery publishes its public half (§8.1, `docs/decisions/0007-discovery-and-cors.md`). Generate it once and keep it: changing it rotates the provider key.
`VAPID_PRIVATE_KEY` identifies the provider to browsers' push services (§10.3, `docs/decisions/0024-web-push.md`). Without it the server runs with Web Push off. Generate it once and keep it: changing it ends every browser's push subscription.
`SHARE_KNOWN_PROVIDERS=true` publishes the known-providers list at `GET /api/providers` (§8.6). It is off by default, because the list exposes who your users federate with (`docs/decisions/0034-known-providers-and-discover-feed.md`).

Calls (§9, `docs/decisions/0028-calls.md`) are configured by optional secrets. Each pair must be set whole or not at all, and the server refuses to start on half a pair.

| Secret | What |
| --- | --- |
| `CALLS_ENABLED` | `true` to host calls (§9), default `false`. Calls are hosted only with this on **and** an ICE provider below. Leave it off in production until direct calls are built (decision 0028). |
| `CALLS_TURN_CLOUDFLARE_KEY_ID`, `CALLS_TURN_CLOUDFLARE_API_TOKEN` | Cloudflare Realtime TURN key. It is the ICE provider when set. |
| `CALLS_TURN_COTURN_SECRET`, `CALLS_TURN_COTURN_URLS` | A coturn shared secret (at least 16 characters) and its comma-separated `turn:`/`turns:` URLs. It is used when Cloudflare isn't set. |
| `CALLS_TURN_TTL` | TURN credential lifetime in seconds, from 600 to 86400. Default 14400. |
| `CALLS_SFU_PUBLIC_IP`, `CALLS_SFU_PUBLIC_PORT` | The SFU's public address. |
| `CALLS_SFU_MAX_PARTICIPANTS`, `CALLS_SFU_MAX_VIDEO_TRACKS` | SFU caps. Defaults 25 and 16. |
| `CALLS_SFU_EGRESS_BPS` | SFU egress budget in **bytes** per second. Default 25165824 (24 MiB/s). |
| `CALLS_SFU_MONTHLY_BYTES` | SFU monthly egress ceiling in bytes. Default 64424509440 (60 GiB). Once a month reaches it, new SFU joins are refused, so calls can't exhaust the project's 100 GiB quota. |

### Password recovery mail

Recovery by mail (§4.1.3, `docs/decisions/0033-account-recovery.md`) is on only when a mail transport is configured. Without one, `POST /api/auth/recover` answers `503`, discovery does not advertise `recovery_endpoint`, and admins can still issue one-time reset tokens from the console. Either kind of token is spent at the provider's recovery page, `https://{DOMAIN}/recover` (`docs/decisions/0035-web-signup-page.md`), or from a client. A configuration that names a transport but is incomplete or invalid stops the server at startup.

| Secret | Meaning |
| --- | --- |
| `MAIL_TRANSPORT` | `resend` or `smtp`. Unset: recovery mail is off (setting any other mail secret without it is an error). |
| `MAIL_FROM` | The sender, e.g. `re-ofscp <no-reply@m.jkbase.app>`. With Resend, its domain must be verified in Resend, or every send is refused. |
| `RESEND_API_KEY` | `resend` only: the API key. Sent only to `https://api.resend.com/emails`; never logged. |
| `SMTP_HOST` | `smtp` only: the server's host name. |
| `SMTP_PORT` | `smtp` only: `465` for implicit TLS; any other port uses STARTTLS, which is required. Default `587`. |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | `smtp` only: both or neither. The password is never logged. |

The jkbase deployment uses `MAIL_TRANSPORT=resend` with `MAIL_FROM` above.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
