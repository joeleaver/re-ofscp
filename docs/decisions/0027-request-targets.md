# 0027: Request targets, repeated query parameters, `GET` bodies

- **Status:** accepted
- **Date:** 2026-12-02
- **Spec:** §4.4.2 *Targets*, §4.5 step 2, §2.5 *Repeated query parameters*
  and *Bodies on `GET` and `HEAD`* (spec main b5b2e33, lost-conn/ofscp#59;
  oracle questions Q96, Q98, Q99).

A signature covers the path and query of the request-target. The router and
the handlers act on a path and query too. If those two ever differ (one side
normalizes dot segments, decodes `%2e`, turns `\` into `/`, drops a
fragment), a request signed for one resource acts on another. §4.4.2 closes
that gap: a verifier verifies the target as sent or its URL-parsed form, and
routes on the same one.

## Decisions

### Non-conforming targets are refused `400` (`signing/verify.rs`)

A signed request whose target is not conforming (§4.4.2: parsing
`https://{authority}{target}` with the URL Standard would change it) is
refused with `400` `bad_request` at the start of §4.5 step 2: after step 1's
header checks, before the authority check and the federation deny check.
The check is `ofscp_core::signing::target::is_conforming`, which uses the
`url` crate (2.5.9 or later, which percent-encodes `^` in a path as the
current standard does).

So every target that is verified is both "as sent" and "parsed": the
verifier, the router (axum, which matches the raw path) and the handlers
(which read the same `Uri`) all see one string. Percent-decoding of path
segments and parameter values happens after, in the extractors.

Unsigned requests are not judged (§4.4.2 applies to signed requests only):
they are routed on the target as received, and dot segments or a trailing
slash simply match no route (`404`).

### A fragment: the parsed form is verified

The `http` crate drops a `#` and everything after it while parsing the
request-target, so neither the verifier nor the router ever sees a fragment
(pinned by `tests/request_targets.rs`, `the_http_layer_drops_a_fragment`).
The verifier therefore cannot refuse a target for its `#`. What it verifies
instead is the target up to the `#`, and that is refused unless it conforms.
URL parsing never lets a fragment change what comes before it, so for any
target that is accepted, that string **is** the target's parsed form, which
§4.4.2 *Verifiers* allows a verifier to use for items 3 and 4 and to route
on. A signature over the target as sent, fragment included, does not verify
(`401`).

### Signers

This provider signs no requests of its own (it receives no provider-signed
requests and sends none, decision 0021). The client signer in `ofscp-core`
(`Signer::sign_request`, used by Postrinch) signs the path and query it is
given; `Request::target_conforms` and `target::parsed_form` let a client
check or build a conforming target. `sign_request` itself is unchanged, so
the published API is too.

### Repeated query parameters (`src/query.rs`)

Every endpoint that reads query parameters takes `QueryParams`, the query
split by the URL Standard's form-urlencoded parser (`form_urlencoded`, the
`url` crate's), and asks it for the parameters the specification defines
for that endpoint: the §7.2 paging parameters (`cursor`, `direction`,
`limit`) on the message, reply, reaction, member, join-request and invite
listings; `type`, `limit` and `cursor` on the notification feed;
`scopeType` and `scopeId` on the notification-setting `DELETE`. A defined
parameter given more than once, names compared after decoding, is `400`
`bad_request`. Other parameters are ignored, repeated or not.

The check is made where the endpoint reads its parameters: after
authentication, and after the endpoint's `404`s (an unknown group, channel
or message, or a channel answered as unknown, §11.3). For the message
listings this moved the parsing of the paging parameters, a bad cursor's
`400` included, after the channel and message lookups; before, a bad cursor
was answered before a missing channel's `404`.

The admin API's query parameters are not OFSCP parameters and keep their
own parsing.

### Bodies on `GET` and `HEAD`

§2.5 lets a provider treat such a body as empty, or read it. This provider
reads it, like any other signed body: the digest covers it (`400` on a
mismatch, including a digest of the empty body over a non-empty one), the
size limit applies (`413`), and its content is ignored. That is the spec's
second branch, unchanged from before; it is now tested.

### A trailing slash

`DELETE …/messages/{messageId}/` (and `…/reactions/`, `…/reactions/{key}/`)
names no endpoint: a `{…}` placeholder matches exactly one non-empty
segment (§3.4). These match no route and are `404`; nothing is deleted.
`…/reactions/..` and `%2e%2e` spellings are non-conforming targets, so a
signed one is `400`. An unsigned one is refused too: it matches the
signed-only reaction delete with `key` `..` and is `401`, or matches no
route and is `404`.
