# 0007: Discovery document, provider signing key, and CORS

- **Status:** accepted
- **Date:** 2026-11-25
- **Spec:** §3.1 (discovery), §3.4 (CORS, settled in lost-conn/ofscp#11;
  "Scope" in lost-conn/ofscp#21, merged),
  §4.1.1 (registration modes, lost-conn/ofscp#18), §8.1 (provider signing
  identity); schema `schemas/v0.1/provider-discovery.json`

## Context

Forumall's browser client (served from `lostconnection.dev`) signs
requests to other providers and sends them cross-origin. Without CORS the
browser's preflight to us got `405`, so no signed cross-provider request
from it could reach us. Discovery (`/.well-known/ofscp-provider`) was also
missing; peers need it to check our identity, our registration mode, and
our provider signing keys.

## Decisions

### CORS (§3.4)

- One middleware (`src/cors.rs`), installed outside problem rendering and
  signature verification. It applies to every `/api/…` path except the
  admin API, and to every `/.well-known/ofscp…` path, whether or not a
  route exists there (a `404` from a cross-origin caller is still readable).
- A **preflight** (`OPTIONS` with `Origin` and
  `Access-Control-Request-Method`) is answered `204` before routing, with
  the spec's method and header lists, `Access-Control-Max-Age: 600`, and
  the response headers below. The requested method and headers are not
  checked: the browser compares them against the lists. `OPTIONS` without
  `Access-Control-Request-Method` is not a preflight and is routed as usual
  (`405`).
- **Every response** to a request with `Origin` on those paths, problems
  included, carries `Access-Control-Allow-Origin: *`,
  `Access-Control-Expose-Headers` (the allow list plus `retry-after` and
  `etag`) and `Vary: Origin`. `Access-Control-Allow-Credentials` is never
  sent.
- Responses to requests **without** `Origin` on those paths still carry
  `Vary: Origin`, so a shared cache (discovery is `public`) never serves a
  header-less copy to a browser.
- **Not applied** to `/api/admin` and `/api/admin/…` (matched by whole path
  segment, so `/api/administrators` is still an OFSCP path) or to `/admin`.
  The admin console uses a `SameSite=Strict` session cookie plus CSRF
  protection and stays same-origin (0005). A cross-origin preflight to it
  gets no `204` and no CORS headers, so browsers refuse the request.
  This follows §3.4 "Scope" (lost-conn/ofscp#21, merged): the CORS
  requirements cover the endpoints the spec defines plus every
  `/.well-known/ofscp…` document. A request is in scope when its method
  and path match a spec endpoint template, each `{…}` matching exactly one
  segment; no template begins `/api/{…}`, so `/api/admin/…` matches none,
  while every other `/api/` path keeps CORS (a superset of the templates).
  A provider's own non-standard endpoints, even under `/api/`, are outside
  them. A provider SHOULD NOT open an endpoint that uses ambient
  credentials cross-origin, and SHOULD keep its non-standard endpoints
  under a prefix that matches no standard endpoint, since a request that
  matches one is in scope whatever it does (`/api/admin/…` matches none).
- **Media and uploads (future):** when attachments land, attachment `url`s
  and pre-signed `uploadUrl`s need `Access-Control-Allow-Origin: *`
  (never `Allow-Credentials`) wherever they are hosted, and an `uploadUrl`
  preflight must allow `PUT` and `content-type` plus whatever the storage
  needs (§3.4 "Scope"). The `X-OFSCP-*` headers are not required there.

### Provider signing key (§8.1)

The schema requires `provider.publicKeys` with at least one entry
(`minItems: 1`), and §8.1 says every provider **MUST** publish one or more
Ed25519 signing keys. An empty list would make our discovery document
invalid for every reader, so we publish a real key.

- **Where it lives:** the `PROVIDER_SIGNING_KEY` secret, a 32-byte Ed25519
  seed in base64 (the same encoding as `ADMIN_SECRET_KEY`). It is
  **required**: the server refuses to start without a valid key. A secret
  keeps the private key out of the database and its backups. Forumall's
  approach, generating a key on first boot and storing it in the database,
  needs no operator step, but the private key then travels with every
  backup.
- **Key id:** `psk-` + unpadded base64url of the first 16 bytes of the
  SHA-256 of the public key. The same secret always publishes the same id,
  and a new secret always publishes a new one, so no second setting can
  drift out of step with the key.
- **`created_at`** is omitted (it is optional and the server cannot know
  when the secret was generated).
- **Our own signatures** (superseded by 0021): a provider-signed request
  naming this provider is no longer verified. No route accepts provider
  signatures (lost-conn/ofscp#42), so it gets `401` like any other
  provider signer, and its discovery document is never fetched.
- **Rotation (planned, not built):** nothing signs with the key yet, so
  replacing the secret is safe today. Once we send provider-signed requests
  (webhooks, §10), rotation becomes a window:
  1. Add an optional `PROVIDER_SIGNING_KEY_PREVIOUS` (a seed, like the
     current key). Its public half is published in `provider.publicKeys`
     after the current key and accepted by our own-signature check;
     outbound requests are signed with the current key only.
  2. To rotate: move the current seed to `PROVIDER_SIGNING_KEY_PREVIOUS`,
     set a new `PROVIDER_SIGNING_KEY`, deploy.
  3. Peers that cached the old document re-fetch on the unknown key id
     (§8.1). A request signed with the old key that is already in flight
     when the deploy lands still verifies, because the old key is still
     published. (Retries are re-signed with a fresh timestamp, so they
     use the current key.)
  4. Once no request signed with the old key can still verify (its
     timestamp is past the 300 s skew window) and peers' cached copies of
     the old document have expired (discovery's `max-age`, 300 s), remove
     `PROVIDER_SIGNING_KEY_PREVIOUS` and deploy.

  `ProviderKey::published` already returns a list, and discovery's
  `publicKeys` is derived from that same list, so step 1 only adds an
  entry there.

### Discovery document (§3.1)

- Built from configuration and serialized **once at startup**; a strong
  `ETag` is the base64url of the first 16 bytes of the body's SHA-256.
  `If-None-Match` (weak comparison, lists and `*` honoured) gets `304`.
- `Cache-Control: public, max-age=300, must-revalidate`, as Forumall.
- `provider.domain` is the canonical authority from `DOMAIN`.
- `authentication.registration` is our mode (`invite` or `closed`, 0004).
  A closed provider omits `registration_endpoint` (§4.1.1 SHOULD).
- `contact` is required by the schema: `PROVIDER_CONTACT`, defaulting to
  `mailto:admin@{host of DOMAIN}`.
- `capabilities` states only what is implemented today, and each grows as
  its feature lands:
  - `messageTypes`: the types a create accepts (`message`, `memo`,
    `article`, from the list message validation itself uses), and
    `reaction`, which has its own endpoints and commands (§7.1).
  - `tiers`: all four.
  - `federation.realtimeDelivery: "direct-ws"`: a remote actor connects to
    our `/api/ws`, authenticates with its home provider's keys and
    subscribes to whatever channel it can read (§8.5; 0010).
  - `discovery`: `discoverFeed: true`, and `sharesKnownProviders` from
    `SHARE_KNOWN_PROVIDERS` (default `false`). Both were `false` until
    the known-providers list and the discovery feed landed (0030).
  - `metadataSchemas` and `limits` are omitted: we define no metadata
    schemas, and uploads (`limits.maxUploadBytes`, §5.8) are not built.

  The deprecated `endpoints` section is not sent.
- The wire types live in `re-ofscp-types::discovery`, so clients and a
  future §10 receiving route (§8.1 provider-signed verification, see 0021)
  can reuse them.
