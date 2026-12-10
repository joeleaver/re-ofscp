# 0034: Known providers and the discovery feed

- **Status:** accepted
- **Date:** 2026-12-07
- **Spec:** §8.6 *Known providers*, §11.2 *Discoverability*, §11.3
  *Effective read access*, §3.1 `capabilities.discovery`; schemas
  `providers-response.json`, `discover-response.json`.
- **Amends:** 0007 (both discovery capabilities were advertised `false`).

Both features are optional in v0.1. We build them because a provider that
users can find content on is worth more than one they can't. The rules
below keep them from leaking anything the rest of the server protects.

## Known providers (§8.6)

### Storage (schema change)

A new rhypedb type, `KnownProvider` (`schema.rhype`), with one row per
peer: `domain` (`@unique`), `source` (`federated` or `manual`), `name`,
`note`, `added_by`, `added_at` and `last_seen_at`. Adding a type to an
existing database needs no migration. `tests/schema_upgrade.rs` covers it.

### Where entries come from

- **Federation.** The `Verifier` reports the home provider of every remote
  actor whose signature verifies, over HTTP and on the WebSocket handshake
  (`signing::PeerSink`). Such a provider published that actor's keys, so it
  is a working OFSCP provider we have actually federated with. A provider is
  written at most once an hour (a new row, or its `last_seen_at`), in a task
  of its own, with at most four writes at once. The request that verified
  never waits on the write.
- **Admins** add, pin and remove entries through the admin API (below). An
  admin-added entry is `manual`. Adding a domain that is already a
  `federated` entry *pins* it, which makes it `manual`.
- **Scraping peers' lists is not built.** §8.6 describes growing the list
  from peers' `GET /api/providers`. We don't, for three reasons:
  - A scraped entry is a domain someone else chose, never checked by us. Any
    peer could fill our list with names of its choosing (list poisoning).
  - The discovery feed fetches from every known provider. Scraped entries
    would let any peer steer which hosts we send requests to. The SSRF
    rules contain the damage, but not the steering or the traffic.
  - Entries learned from verified signatures are proven OFSCP providers
    that our own users interact with, which is what a recommendation
    source should be. An operator who wants a peer we haven't met can add
    it by hand.

  If scraping is wanted later, scraped domains belong in a separate,
  unshared candidate list. They would be promoted only once a signature
  from them verifies.

### Policy first (§8 *Authorization*)

A peer the federation policy denies is never recorded and can't be added
(`409`). It is never listed in `GET /api/providers`, and its feed is never
fetched. A peer denied *after* it was recorded keeps its row, so lifting
the denial restores it. While denied, it shows only in the admin view, with
`denied: true`. The policy is checked when a peer is recorded, and again
each time the list is read. Our own domain is never an entry.

### Bound

At most 1000 entries (`MAX_KNOWN_PROVIDERS`). A new federated peer evicts
the federated entry seen longest ago. Manual entries are never evicted. If
every entry is manual, a new federated peer is not recorded and an admin
add gets `409`. Names are at most 100 characters and notes at most 200,
with no control characters.

**List poisoning.** Wildcard DNS makes signing domains free under one
name: anyone with `*.wild.example` can sign from as many authorities as
they like, each a new federated entry. Unchecked, they would evict genuine
peers and then lead the feed fetch (most recently seen first). So one
registrable domain (`crate::registrable::registrable_group`: the ICANN
section of the Public Suffix List, private suffixes such as `workers.dev`
folded into their ICANN parent, as for the replay and outbound quotas in
0001 and 0006) holds at most 10 federated entries
(`MAX_FEDERATED_PER_GROUP`). A new one past that evicts its own group's
entry seen longest ago, never another provider's. Manual entries don't
count towards the cap.

*Residual risk:* someone who registers many distinct registrable domains
(and serves keys and verified signatures from each) can still fill the
federated part of the list, 10 entries per domain they pay for. The
damage is bounded: manual entries are never evicted, the policy can deny
them, the feed fetch keeps only pointers to the peer's own channels, and
every fetch goes through the SSRF rules. Weighting by what our users do
(entries our users follow or message rank above signers we only verified)
would narrow it further; it needs counting that interaction, which nothing
records yet.

### Sharing: `SHARE_KNOWN_PROVIDERS`, default off

`GET /api/providers` answers `403` unless the operator sets
`SHARE_KNOWN_PROVIDERS=true`. With it on, it returns every permitted entry,
sorted by domain: `domain`, `name` if set, and `addedAt`. Notes and who
added an entry are never shared. `capabilities.discovery.sharesKnownProviders`
follows the setting.

It is a deployment secret rather than an admin-console switch:

- The discovery document is built once at startup, with an ETag, and peers
  cache it for 300 s. A runtime switch would advertise a stale answer.
- Sharing exposes part of the federation graph: who our users talk to.
  That is a privacy posture for whoever runs the deployment, like
  `REGISTRATION`, not something to flip casually.
- §8.6 says providers SHOULD weigh this before enabling it. Off by default
  is the conservative reading.

The admin view reports whether sharing is on (`shared`), so operators can
see what peers see.

### Admin API

| Route | Role | Audited as |
| --- | --- | --- |
| `GET /api/admin/known-providers` | read_only | — |
| `POST /api/admin/known-providers` | operator | `known_provider.add` |
| `DELETE /api/admin/known-providers/{domain}` | operator | `known_provider.remove` |

`POST` answers `201` with a new entry, or `200` with a pinned one.
Removing a federated entry means it is learned again at its next verified
signature. The federation policy is how to keep a peer out. Operators
manage the list, as they manage federation rules, because removing or
adding a peer is routine curation.

## The discovery feed (§11.2)

`GET /api/discover` takes a signed or unsigned request and returns a §7.2
page (`{items, page}`) of pointers. `capabilities.discovery.discoverFeed`
is `true`.

### Local channels

A local channel is listed only when:

- its **group tier and its own tier are both `discoverable`**. A
  discoverable channel in a `group`-tier group is members-only (§11.3), so
  it is not listed. A `public` channel is readable but was not offered for
  recommendation, so it is not listed either;
- **and** the viewer can read it now under the §11.3 rule
  (`groups::access::can_read_channel`). A `view` permission that leaves the
  viewer out hides the channel, and from an anonymous viewer always.

The check runs per request against the rows as they are then, never from a
cache.

### Finding the candidates

The candidates are one query, `Channel.filter(.tier == "discoverable" &&
.status == "active").limit(1000)`, with both conditions in the query so the
limit counts only rows that qualify.

`Channel.tier` is deliberately **not** `@indexed`. At the pinned rhypedb
(b33eed5, and still at b7679c9), adding `@indexed` to a field of a populated type indexes only
rows written afterwards; it does not backfill (`rhypedb-server`'s
`POST /admin/reload` notes say so, and only `@fulltext` backfills). An
indexed filter would then miss every channel made discoverable before the
deploy. `tests/schema_upgrade.rs` seeds such a channel under the previous
schema and checks the feed lists it after the upgrade; it fails if the
index is put back. A rewrite of every channel at startup would populate
the index, but it races any concurrent tier change and costs a write per
channel on each start. Type-level `@index(...)`, which does build for
existing rows, arrives in a later rhypedb; using it waits for a rhypedb
bump, which is its own PR.

Without the index the query reads the active channels. Each feed request
also reads up to a page of histories for samples, and the endpoint is
unsigned, so it is rate-limited per client address: 20 at once, then 30 a
minute (`discover::PER_SOURCE_BURST`, `PER_SOURCE_PER_MINUTE`), `429` with
`Retry-After` past that.

An entry that is dropped after paging (a channel the viewer can no longer
read by the time its sample is read) leaves that page short, while its
cursors still step past it. §7.2 caps a page at `limit` without asking for
a full one, and `nextCursor` still says whether more follow.

Each local item carries `channel` and `groupId` as object URIs, `provider`,
and a `sample`. The sample is the newest message that is not deleted, among
the channel's 20 newest timeline items. It is read through the same history
path a client uses, which applies the access rule again. A channel the
viewer can no longer read by then is dropped from the page. A channel with
no live message has no sample.

### Known providers' channels

Every 15 minutes (first 30 s after startup, once the federation policy
has loaded) a background task fetches the feeds of up to 100
permitted known providers, most recently seen first, four at a time. All
fetches go through the SSRF-safe `OutboundClient`: https only, public
addresses only, no redirects, timeouts and size caps, and the policy
checked again. For each peer:

1. Fetch `/.well-known/ofscp-provider`. It must answer 200, name the peer
   (§3.1), and advertise `discoverFeed: true`. Otherwise the peer
   contributes nothing.
2. Fetch one page of `/api/discover?limit=100`, and keep only pointers to
   channels **the peer hosts**:
   - the channel URI names the peer (a bare id counts if `groupId` names
     its group on the peer);
   - `provider`, if present, is the peer;
   - `groupId`, if present, is the channel's own group.

   Anything else is dropped, so no peer can make us recommend a third
   party, or one of our own channels.
3. Drop `sample` and `metadata`. Whether a viewer may read a remote
   channel is the peer's decision, and we can't check it (§11.3).
   Re-serving the peer's content would make the feed a second store
   (§11.2) of untrusted text (security requirement 8). Clients read the
   channel live from its home provider, which applies its own access rule.

If a peer's fetch fails, its last items are kept until they are 6 hours
old. A peer removed from the list (by an admin, or evicted), or denied,
drops out at once: every feed request reads the list and the policy, and
shows cached items only of peers that are on it and permitted now.

### Ranking

Newest first: a local channel ranks by its creation time, a remote one by
when we first saw its peer recommend it. Ties break by channel URI. The
order is total and stable, so the opaque cursors (scope `discover`) walk it
without gaps or repeats. `direction=forward` walks oldest first. No
popularity signal is used: that would need counting reads, which we don't
do.
