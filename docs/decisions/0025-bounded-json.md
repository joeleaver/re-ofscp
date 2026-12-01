# 0025: Bounded, round-trippable JSON

- **Status:** accepted
- **Date:** 2026-11-30
- **Spec:** §5.4 (metadata may hold any JSON), §7.1 (frames), §2.6 (`400`).
  The spec sets no limit on nesting; the limits here are provider policy.

JSON that a client sends is stored as text, read back, and sent on inside
pages and events. The server must not accept what it cannot read back, nor
send what another party's parser would not read.

## Decisions

### What is accepted (`src/json_text.rs`)

A JSON text from outside this provider (a request body, admin ones included,
a WebSocket frame, a fetched document) is refused if:

- it nests more than **64** arrays and objects, itself included
  (`MAX_DEPTH`). For a frame that counts its envelope; or
- an object in it, at any depth, has a member named
  `$serde_json::private::RawValue` or `$serde_json::private::Number`. Those
  are serde_json's own, whichever of its features a build turns on, so
  turning a feature off is not relied on. Only these exact names, however
  escaped: similar names, and the same strings as values, are ordinary.

It applies to the whole text, to members the server ignores and to members
repeated later. It is checked where the syntax is, with the same answer: the
route's `400`, `bad_request` on the WebSocket (with the command's
`correlationId`, if it has a usable `id`), an invalid key document.

The check reads the text, so it neither recurses nor interprets a value.
`Object`, `Bounded` and `json_text::from_slice` are the ways to decode such a
text; `serde_json` alone is not.

The **join body** is exempt. Decision 0020 ignores a JSON body a join does not
use, whatever it holds, and of one it does use only a string is read.

### Objects and arrays

A derived struct also reads a JSON array, field by field. `Object<T>`
refuses that for a whole text. The nested objects that requests and key
documents carry refuse it in their own types (`object_struct!` in
`ofscp-core`, `RoleDefinition` in `re-ofscp-types`, `Object<RawKey>`); a
struct with a flattened map, such as `MetadataObject`, reads only an object.

### Numbers

`float_roundtrip` is on, so a stored number reads back as the one that was
accepted. It was already on in test builds, through a dependency.

### Reading what is stored

A row may hold what the rules above would refuse, or text that is damaged. It
must not fail the listing it is in, be shown to anyone who could not read it,
or be overwritten by a change to something else. Each is logged by its id or
handle, without its contents, as a warning once per process.

- **Metadata** that is over **120** levels (`MAX_STORED_DEPTH`: wider than 64,
  so that what is already stored stays readable, and below the usual parser
  limit of 128 with the envelopes added), has a reserved name or is malformed
  reads as an empty list. In a message, group or channel, changes to other
  fields write it back as it stands (`StoredList`). A profile's, privacy
  settings' or presence's has its own column. A request that sets the list
  replaces it; a presence `PUT` sets the whole presence, so one without
  `metadata` clears it.
- **A message** whose document cannot be read keeps its place, in listings,
  replies and replays alike, with its id, author, type and times and an empty
  plain-text body. Who may read it is decided by its channel, as before. An
  edit by its author is a `409`; it can be deleted.
- **A channel** whose document cannot be read is readable by the group's owner
  alone, since its `view` list is not known. Changing it is a `409`; it can be
  deleted. It still exists, so follows and markers are kept.
- **A group** whose document cannot be read keeps its tier and join policy,
  which are columns of their own, and grants `post`, `moderate` and `manage`
  to its owner alone. Custom roles are not known, so they hold nothing. A
  channel's own entries (`post:<type>`, `react`, `view`) still apply, as in
  any group, so a member one names may still post there; nobody gains
  anything. Changing it is a `409`; the owner can delete it.
- **Visibility, allow and deny lists** that cannot be read stay an error: no
  default for them is safe.

The alternative for the first three, leaving the row out, would make a
message, or a group with its members, disappear silently, and make pages and
follows treat it as deleted.
