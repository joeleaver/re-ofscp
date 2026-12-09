# OFSCP v0.1 conformance

This is re-ofscp's map of the [OFSCP spec](https://github.com/lost-conn/ofscp/blob/main/docs/ofscp_spec.md)'s §12 compliance checklist: every item, with its status here and the code, tests and decision records that back it. It is checked against the spec `main` that CI clones. Last re-checked against spec `main` d0dab74.

`crates/re-ofscp-server/tests/conformance_doc.rs` keeps this file honest. It fails if a §12 item has no row here, if any word of an item changed since its row was last checked, if a status is not one of the five below, if a Done row names a session that still has work on it, if any table but the checklist's is stored here (counts are printed, not stored: see *Summary*), or if a cited file, test or decision record does not exist. When the spec adds, removes or rewords an item, that test goes red until the row has been re-checked.

**Every PR keeps this file true.** If your change finishes, starts or breaks a §12 item, update its row in the same PR.

## How to read it

- **ID:** `M` provider MUST, `S` provider SHOULD, `Y` provider MAY, `C` client MUST, `CS` client SHOULD, numbered in spec order.
- **Item:** the opening words of the spec's item. Read the spec for the whole of it.
- **Spec text:** the first 12 hex digits of the SHA-256 of the item's whole text as the spec writes it, `**` removed. When the spec rewords an item, re-check the row against the new text, then set the new hash; the test's failure message prints both.
- **Status:**
  - **Done:** built and tested, with no part waiting on anyone.
  - **In progress:** not finished; the remaining work belongs to the named session of the current batch. The evidence says which part already works.
  - **Partial:** part is built and nobody is working on the rest.
  - **Missing:** not built and nobody is working on it.
  - **N/A:** does not apply to a provider.
- **Evidence:** paths are relative to `crates/re-ofscp-server/` unless they start with `crates/`, `docs/` or `admin-web/`. `file.rs::name` names a test function. "decision NNNN" is `docs/decisions/NNNN-*.md`. Evidence points at where an item is done; it is not a line-by-line proof of every clause.

re-ofscp means to implement the whole spec, optional parts included, so no item is opted out.

## How conformance is checked

- **The spec's own JSON Schemas.** Integration tests run the real server against a real `rhypedb-server` and validate response bodies and live events against `schemas/v0.1` from the spec checkout (`common::schema`, `common::assert_valid` in `crates/re-ofscp-server/tests/common/mod.rs`).
- **Byte-for-byte vectors.** `crates/ofscp-core/tests/vectors.rs` reproduces the spec's request-signing, WebSocket-authenticate and `dmId` vectors.
- **Every spec sample.** `crates/ofscp-core/tests/roundtrip.rs` and `crates/ofscp-core/tests/ws_roundtrip.rs` decode and re-encode each sample in the spec's `tests/` directory and fail on a sample with no type.

## Summary

The counts per section and status are not stored here. A count kept in this file goes wrong whenever two PRs each change a row's status: each merges cleanly, and their sum leaves the line wrong, while every PR also conflicts on it. Print them, computed from the rows below:

```bash
cargo test -p re-ofscp-server --test conformance_doc -- --exact print_summary --nocapture
```

## Checklist

### Provider MUST

| ID | Item | Status | Evidence | Spec text |
|---|---|---|---|---|
| M1 | Support password-based login, and registration according to the advertised registration… | Done | `src/accounts/register.rs`, `src/accounts/routes.rs`; `tests/registration.rs`, `tests/accounts.rs`; decision 0004 | `2a747fe4acc2` |
| M2 | Issue scoped, short-lived bootstrap tokens on registration/login (§4.2) | Done | `src/accounts/bootstrap.rs`; `tests/accounts.rs`; decision 0004 | `91e0ef40d9d8` |
| M3 | Implement device key registration (bootstrap-authenticated), listing, and revocation, closing revoked… | Done | `/api/auth/device-keys` in `src/router.rs`, `src/accounts/keys.rs`; close 4003 in `src/ws/lease.rs`; `tests/ws_revocation.rs` | `ff12940e4a19` |
| M4 | Encode every `public_key` as the raw 32-byte Ed25519 key in… | Done | Registration check in `src/signing/canonical.rs`; an unusable entry in a fetched keys document is ignored on its own in `src/remote_keys/document.rs`; `tests/remote_keys.rs::an_unusable_entry_is_ignored_and_the_rest_are_used`; decision 0006 | `4afb78facbcf` |
| M5 | Validate Ed25519 request signatures over the §4.4.2 canonical string, including… | Done | `src/signing/verify.rs`, `src/replay/`; `tests/signed_requests.rs`, `tests/replay_http.rs`, `tests/replay_order.rs`, `tests/replay_restart.rs`; decision 0001 | `f01ae5cf39e7` |
| M6 | On a signed request, refuse a target that is not… | Done | `tests/request_targets.rs`; decision 0027 | `28b137f10a48` |
| M7 | Apply the outbound-request rules (https only, public addresses only, no… | Done | `src/outbound/`; `tests/outbound.rs` | `8a9293a858e5` |
| M8 | When acting as a client, never send a body on… | Done | `crates/ofscp-core/src/signing/client.rs`, `crates/ofscp-core/src/signing/target.rs`; the provider fetches no attachments; decision 0015 | `1fd2b92a7d10` |
| M9 | Apply federation allow/deny policy to every outbound request (including to… | Done | `src/federation/`; `tests/federation_signers.rs`, `tests/push.rs`; decision 0008 | `db534a4a5804` |
| M10 | Allow cross-origin access per §3.4 (CORS preflight and headers; no… | Done | `src/cors.rs` (API, discovery, attachment and `uploadUrl` scopes); `tests/discovery_cors.rs`, `tests/media_serve.rs::a_preflight_allows_unsigned_reads`, `tests/media_uploads.rs::the_upload_url_answers_a_preflight_for_put`; decisions 0007, 0029 | `8f81fd535c92` |
| M11 | Authenticate WebSocket connections via the signed `auth.challenge`/`authenticate` handshake (§7.1), answering… | Done | `src/ws/handshake.rs`, `src/signing/ws.rs`; `tests/ws.rs`; decision 0010 | `03cd8653e07b` |
| M12 | Follow the WebSocket envelope and command rules (§7.1): accept commands… | Done | `src/ws/wire.rs`, `src/ws/protocol.rs`; `tests/ws.rs` | `436dd20d0005` |
| M13 | Subscribe the readable channels of a partially refused `subscribe` and… | Done | `src/ws/commands.rs`, `src/ws/registry_subs.rs`; `tests/ws_channels.rs` | `1b6c9d474a10` |
| M14 | Serve user public keys via the `/.well-known/ofscp/users/{handle}/keys` endpoint (`200` +… | Done | `src/router.rs`, `src/accounts/keys.rs`; `tests/accounts.rs` | `df64588168ff` |
| M15 | Re-fetch keys or discovery on an unknown `key_id` before rejecting;… | Done | `src/remote_keys/fetch.rs`, `src/remote_keys/reconfirm.rs`; `tests/remote_keys.rs`, `tests/remote_keys_reconfirm.rs`; decision 0006 | `4be8a4ae6870` |
| M16 | Reject a keys response whose `actor` is not the requested… | Done | `src/remote_keys/document.rs`; `tests/remote_signers.rs` | `1e2b6ba891d5` |
| M17 | Support group and channel management (create/read/update/delete) with the permission model… | Done | `src/groups/ops.rs`, `src/groups/routes.rs`; `tests/groups.rs`; decision 0014 | `c26abcf866f2` |
| M18 | Accept an optional group `avatar` on create and on update (`manage`), clear it… | Done | `src/groups/avatar.rs`, `src/groups/model.rs`, `src/groups/store_group_writes.rs`, `src/media/holders.rs`; `tests/group_avatar.rs::an_avatar_is_set_on_create_and_on_update_and_returned`, `tests/group_avatar.rs::the_avatar_returned_is_no_change_even_from_another_manager`, `tests/group_avatar.rs::null_clears_the_avatar`, `tests/group_avatar.rs::a_refused_avatar_changes_nothing`, `tests/group_avatar.rs::a_remote_manager_may_set_a_url_on_another_origin_only`, `tests/group_avatar.rs::no_spelling_of_anothers_upload_passes_for_a_url_not_hosted_here`, `tests/group_avatar.rs::a_remote_url_must_be_canonical_and_bounded`, `tests/group_avatar.rs::a_former_avatar_is_swept_after_a_change_a_clear_and_a_delete`; a non-`https` stored one is never returned and the next write clears it (`src/groups/model_tests.rs`). A hosted URL must be the caller's own live local `image/*` upload; an avatar must be a canonical `https` URL of at most 2048 bytes; a URL not hosted here (by parsed origin and path) is refused from a local caller and stored as given, never fetched, from a remote manager (decision 0029, *Group avatars*) | `09406e6b4b68` |
| M19 | If discovery carries a `provider.icon`, make it a stable `https` URL,… | Done | `src/provider_icon/mod.rs`, `src/provider_icon/store.rs`, `src/admin/routes/provider.rs`, `src/discovery.rs`, `src/media/holders.rs`; `tests/provider_icon.rs::an_icon_set_is_served_in_discovery_as_a_stable_provider_upload`, `tests/provider_icon.rs::only_a_raster_image_is_an_icon`, `tests/provider_icon.rs::an_icon_over_the_upload_limit_is_refused`, `tests/provider_icon.rs::replacing_the_icon_releases_the_old_upload_to_the_sweeper`, `tests/provider_icon.rs::removing_the_icon_takes_it_out_of_discovery_and_frees_its_upload`, `tests/provider_icon.rs::without_media_there_is_no_icon`. The operator uploads it through the admin API (owner role, audited); it is the provider's own live local upload, its `image/*` type confirmed from the bytes, with no `expiresAt`, held as `p icon` until changed or removed, and discovery carries it only while media is on and its URL is `https` (decision 0029, *Provider icon*) | `cba54707376e` |
| M20 | Answer `GET /api/groups/{groupId}/channels` as `GET /api/groups/{groupId}` answers the same caller:… | Done | `list_channels` goes through `read_group` in `src/groups/ops.rs`; `tests/groups_access.rs` | `745cb20b326f` |
| M21 | Refuse with `400`, changing nothing, a channel `PATCH` whose body… | Done | Calls hosted: a `call` channel takes a positive integer or `null` and refuses anything else, and a `text` channel refuses any `callLimit`, `null` included, each refusal changing nothing (`src/groups/model.rs`; `tests/calls_sessions.rs::call_limit_caps_the_call`, `src/groups/model_tests.rs`). Calls not hosted: every `callLimit` is refused (`tests/calls_gate.rs::a_call_limit_is_refused`). Decision 0028 | `70778dde1e63` |
| M22 | Support group membership: join/leave, member listing, roles, per-group nicknames, `member.updated`,… | Done | `src/groups/member_routes.rs`, `src/groups/joining.rs`; `tests/groups_membership.rs`, `tests/groups_member_edits.rs`; decision 0020 | `8e000e6a6a33` |
| M23 | List the owner among the members with role `owner` when… | Done | `src/groups/roster.rs`, `src/groups/paging.rs`; `tests/groups_membership.rs`; decision 0026 | `d58e27d8d79c` |
| M24 | Treat an optional request body as absent only when it… | Done | `src/optional_body.rs`; `tests/optional_bodies.rs`, `tests/undefined_bodies.rs` | `1a779a9062ab` |
| M25 | Answer `400` `bad_request` to a request (signed or not) whose… | Done | `src/query.rs`; `tests/repeated_params.rs` | `f4a77339582a` |
| M26 | Answer a repeat `join` under the `request` policy with `202`… | Done | `src/groups/join_body.rs`, `src/groups/join_flow.rs`; `tests/groups_join_body.rs` | `f37a26389f97` |
| M27 | List only `pending` join requests, paginated per §7.2 and ordered… | Done | `src/groups/requests.rs`; `tests/groups_join_requests.rs` | `41726ec57d64` |
| M28 | Keep pending join requests across tier and `joinPolicy` changes; reject… | Done | `src/groups/admission.rs`; `tests/groups_admission.rs` | `d1e0e60d07f4` |
| M29 | On invite creation, reject a zero-length or non-JSON body (`{}`… | Done | `src/groups/invites.rs`, `src/groups/invite_routes.rs`; `tests/groups_invites.rs`; decision 0019 | `7448f6bd9236` |
| M30 | On `redeem`, check the invite first (`404` unknown or expired,… | Done | `src/groups/invite_routes.rs`; `tests/groups_invites.rs`, `tests/invite_races.rs` | `ca834d38c3b4` |
| M31 | Consume one use of an invite (`uses` incremented) for each… | Done | Uses counted and capped atomically, for redeem and `/guest`, none for an already-member `200` (`src/groups/invite_store.rs`; `tests/groups_invites.rs::members_redeeming_keep_their_role_and_use_nothing`, `tests/groups_invite_races.rs::concurrent_redemptions_never_exceed_max_uses`, `tests/guests.rs::a_guest_invite_provisions_a_guest_member`, `tests/guests.rs::two_guests_racing_for_the_last_use_get_one_account`; decisions 0019, 0031) | `1b8bac1ce671` |
| M32 | On `/invites/{token}/guest`, check in this order and answer the first… | Done | `src/groups/guests.rs`; `tests/guests.rs::provisioning_checks_the_body_then_the_invite`; decision 0031 | `f499d0fc690b` |
| M33 | Give a guest provisioned through `/invites/{token}/guest` role `guest`, whatever the… | Done | `src/groups/guests.rs`; `tests/guests.rs::a_guest_invite_provisions_a_guest_member`, `tests/guests.rs::a_guest_joins_only_its_own_group_and_only_as_guest`, `tests/guests.rs::an_approval_refuses_an_expired_guest_unless_already_a_member`, `tests/guests.rs::an_expired_guest_joins_nothing_and_is_revoked`; decision 0031 | `e9eb62b3ca7c` |
| M34 | Refuse with `403`, after the authorization checks and changing nothing,… | Done | Role changes, transfers and group creation by a guest refused (`src/groups/guests.rs`, `src/groups/transfer.rs`; `tests/guests.rs::a_guest_joins_only_its_own_group_and_only_as_guest`; decision 0031). No guest account can own a group here, so the guest-owner clauses cannot arise (decision 0026) | `2f608e475ce4` |
| M35 | Treat the user in the group's `owner` field as its… | Done | `src/groups/transfer.rs`, `src/groups/owner_store.rs`; `tests/groups_transfer.rs`, `tests/groups_transfer_races.rs`; decision 0026 | `8d7f71936fe6` |
| M36 | While the ownership is disputed (the user in the `owner`… | In progress | The disputed state cannot arise without guests or legacy data (decision 0026, "Extra owners and disputed ownership"); the guest-merge refusal and the operator's settle path come with guest accounts (session `optional-items`) | `5e8b560fec0a` |
| M37 | Support message creation of every type (`message`, `memo`, `article`) with… | Done | Text, reference, tags, metadata, `post:<type>` and `replyOnly`: `src/messages/ops.rs`, `src/messages/validate.rs`; `tests/messages.rs`. Attachments: a local author's own uploads (`src/messages/uploads.rs`, `src/media/hosted.rs`; `tests/media_refs.rs::a_local_author_attaches_only_their_own_uploads_here`; decisions 0017, 0029) | `fb2ce9e29dbe` |
| M38 | Treat a `reference.provider` as a canonical authority (§2.2), and one… | In progress | Channel and DM references done (`src/messages/validate.rs`, `src/dms/send.rs`; `tests/dms_send.rs::replies_name_a_parent_here_or_on_a_participants_provider`); a pointer's `lastMessage` keeps its `reference.provider` as sent (`src/dms/pointers.rs`). The reaction references of DMs come with DM reactions (session `dms-contacts`) | `77d0d71346b0` |
| M39 | Serve a `Reaction` whose `reference.provider`, if present, is its own… | Done | `src/messages/reactions.rs`, `src/messages/store_reactions.rs`; `tests/messages_read.rs` | `9d311351b51e` |
| M40 | Treat `(author, channelId, clientMessageId)` as idempotent, running only authentication, visibility… | Done | `src/messages/ops.rs`, `src/messages/store.rs`; `tests/messages.rs` | `edb380876d2b` |
| M41 | Carry the full canonical `Message` in `message.created`, `message.updated` and `dm.message`… | Done | `src/messages/fanout.rs`; `tests/messages_live.rs`, `tests/dms_live.rs`, `tests/dms_edits.rs` | `f5435221a73b` |
| M42 | Support message edit (author-only; within `editUntil` when set, with no… | Done | `src/messages/ops.rs`; `tests/messages_edit.rs`; decision 0017 | `b491c9f3b5ea` |
| M43 | Answer an edit of a tombstone `404` (`not_found`), and a… | Done | `tests/messages_edit.rs` | `48d89f1ebf8c` |
| M44 | Support channel reactions over `reaction.add`/`reaction.remove` and `PUT`/`DELETE …/reactions/{key}`, with the… | Done | `src/messages/reactions.rs`, `src/messages/routes.rs`, `src/ws/message_commands.rs`; `tests/messages_reaction_keys.rs`, `tests/request_targets.rs` | `bf77e833a91e` |
| M45 | Send the connection that issued a successful timeline or reaction… | Done | Origin handling in `src/messages/fanout.rs`, `src/ws/live.rs`; `tests/messages_live.rs` | `52c146808032` |
| M46 | Deliver the reaction events (`reaction.added`, `reaction.removed`, `dm.reaction`) of one message… | Done | Changes and no-op answers go out under the log's lock, channel and DM alike (`src/messages/locks.rs`, `src/messages/scoped_reactions.rs`; `tests/messages_reaction_order.rs`, `tests/dms_reactions.rs`; decision 0017); `dm.reaction` carries the message id (`src/messages/fanout.rs`) | `fa1e444834c3` |
| M47 | Accept `typing.start` only from an actor who can read the… | Done | `src/messages/typing.rs`, `src/ws/typing.rs`; `tests/messages_live.rs` | `8985d6e83525` |
| M48 | Serve channel history and replies holding messages only, tombstones included,… | Done | `src/messages/pager.rs`; `tests/messages_read.rs` | `ee063d9601ba` |
| M49 | Serve a single message at `GET /api/groups/{groupId}/channels/{channelId}/messages/{messageId}` (an anonymous-reader route)… | Done | Channel route: `src/messages/routes.rs`; `tests/messages.rs`, `tests/messages_edit.rs`. DM route: `src/dms/read.rs`; `tests/dms_list.rs::non_participants_get_404_on_every_read_route` | `97228ca2f261` |
| M50 | Accept `text/plain` and `text/markdown` bodies for every message type; store… | Done | `src/messages/validate.rs`, `src/messages/sanitize.rs`; decision 0017 | `d5560381c2d9` |
| M51 | Support single-step media upload at `POST /api/media`, recording its `target`… | Done | `src/media/upload.rs`, `src/media/form.rs`, `src/media/sniff.rs`, `src/media/probe.rs`, `src/media/thumbnail.rs`; `tests/media.rs`, `tests/media_probe.rs`; decision 0029. Two-step uploads refuse unconfirmed inline types at completion: `src/media/presign.rs`; `tests/media_uploads.rs` | `b03c3e12ef35` |
| M52 | Serve attachments as capability URLs: `https`, at least 128 bits… | In progress | Session `media` | `da5423fcbe0e` |
| M53 | Check each attachment in a stored message: for one it… | Done | `src/messages/validate.rs`, `src/messages/validate_tests.rs`, `src/media/hosted.rs` (only a `live` upload is complete); `tests/media_refs.rs::a_local_author_attaches_only_their_own_uploads_here`, `tests/media_uploads.rs::a_two_step_upload_becomes_usable_once_its_bytes_arrive`; decision 0029 | `be8446d8cc5a` |
| M54 | Serve attachments with `Content-Disposition: attachment` (or `Content-Security-Policy: sandbox` where the… | In progress | Session `media` | `02cb33c62c62` |
| M55 | Give remote uploads a stable `url` without `expiresAt`, and never… | In progress | Session `media` | `12d17b46fa7d` |
| M56 | Keep each user's group list at `GET`/`PUT`/`DELETE /api/me/groups` (its own… | Done | `src/my_groups/`; `tests/my_groups.rs`, `tests/my_groups_ws.rs`; decision 0018 | `a1cc4ce04857` |
| M57 | Answer `PATCH /api/me/profile` with the updated `UserProfile`, clear the avatar… | Done | `src/profiles/routes.rs`, `src/profiles/validate.rs`, `src/profiles/avatar.rs`; `tests/profiles.rs`, `tests/media_refs_holders.rs::an_avatar_is_an_image_of_yours_uploaded_here`. An avatar must be the stable attachment URL of the caller's own local `image/*` upload here; every other URL is refused (decisions 0009, 0029) | `1e9baac6857c` |
| M58 | Refuse with `400` `bad_request` a C0, DEL or C1 control… | In progress | Display names and overrides done: `src/person_name.rs` (unit tests there), `src/profiles/validate.rs`; decision 0009. Guest creation and claim come with guest accounts (session `optional-items`) | `fc8bfe89e217` |
| M59 | Serve `GET /api/users/{userRef}/profile`, `…/presence` and `…/groups` to signed and anonymous… | Done | `src/router.rs`, `src/privacy/`; `tests/privacy_http.rs`, `tests/profiles.rs` | `ad055f3dea3a` |
| M60 | Treat `PUT /api/me/presence` as a full replace that rejects `offline`… | Done | `src/profiles/routes.rs`; `tests/profiles.rs`; decision 0009 | `31ddee91b7b6` |
| M61 | Support direct messages: deterministic `dmId` derivation, inbox-only storage (no sender… | Done | `src/dms/`, `src/ws/dm_topics.rs`; `tests/dms_send.rs`, `tests/dms_list.rs`, `tests/dms_live.rs`, `tests/dms_edits.rs`, `tests/dms_reactions.rs`, `tests/dms_ws.rs::participants_subscribe_local_or_remote_and_get_one_copy`; decision 0036 | `6c3b6f72e360` |
| M62 | Support the explicit contacts model (request/accept/remove, local and federated) backing… | Done | `src/contacts/`, `src/privacy/seams.rs`; `tests/contacts.rs`, `tests/contacts_federation.rs`, `tests/contacts_caps.rs`, `tests/contacts_take_back.rs`; decision 0030 | `130220658438` |
| M63 | Publish provider signing key(s) in discovery and sign provider-to-provider requests… | Done | `src/provider_key.rs`, `src/discovery.rs`; `tests/provider_signers.rs`; decision 0021 | `994ecead172f` |
| M64 | Accept direct-WS connections from remote actors — resolve remote keys… | Done | `src/ws/handshake.rs`, `src/discovery.rs`; `tests/ws_remote.rs` | `cd705052e9ae` |
| M65 | Support the follow list (`GET`/`POST`/`DELETE /api/me/follows`) as pointers only —… | Done | `src/follows/`; `tests/follows.rs`; decision 0022 | `f2257d8e4044` |
| M66 | Support WebSocket resume (`since` replay with per-message cursors, each edit… | Done | `src/messages/timeline.rs`, `src/dms/live.rs`, `src/ws/wire.rs`; `tests/messages_live.rs`, `tests/dms_ws.rs::a_resume_replays_the_conversation_after_its_cursor` | `e5dad5b6ef18` |
| M67 | Support real-time presence over WebSocket: `presence.subscribe`/`set`, `presence.update` fan-out, connection-derived online/offline,… | Done | `src/ws/presence.rs`, `src/ws/presence_commands.rs`, `src/profiles/presence.rs`; `tests/ws_presence.rs`, `tests/ws_presence_privacy.rs`, `tests/ws_presence_lifecycle.rs`; decision 0037 (cap: lost-conn/ofscp#66) | `626a9a4bb05c` |
| M68 | Support message fan-out + notification endpoints | Done | `src/messages/fanout.rs`, `src/notifications/`; `tests/notifications.rs`; decision 0023 | `413e3ccb51bb` |
| M69 | Enforce tiers per channel and group, using the single effective-read-access… | Done | `src/groups/access.rs`, `src/ws/access.rs`; `tests/ws_access.rs`, `tests/groups_access.rs` | `d96a803dcfb4` |
| M70 | Answer a channel the caller may not read (any §11.3… | Done | `src/groups/readable.rs`; `tests/groups_access.rs` | `c82b227ef81e` |
| M71 | Handle an unsigned request to a route that accepts anonymous… | Done | `tests/groups_access.rs`; decision 0014 | `a94ef541705f` |
| M72 | Support the `private` tier, refusing with `403` (after the `400`… | Done | `src/groups/access.rs`; `tests/groups_admission.rs` | `08c0312b6796` |
| M73 | Expose `GET /api/tiers` endpoint | Done | `src/router.rs`; `tests/groups.rs` | `2c9823bc1dca` |
| M74 | When not offering Web Push, answer `404` to every request… | Done | `tests/push.rs`; decision 0024 | `8869a83c8479` |
| M75 | Apply the guest rules only to accounts the provider itself… | In progress | Guest rules apply only to this provider's own accounts: `src/groups/guests.rs`; `tests/guests.rs::a_remote_actor_is_never_a_local_guest`; decision 0031. Claimed and merged actors come with claim and merge (PR #81, session `optional-items`) | `b68f49eb1991` |
| M76 | On create, store `metadata` as given, rejecting (`400`) an invalid… | Done | `src/messages/validate.rs`, `src/groups/validate.rs`; `src/profiles/validate/tests.rs::metadata_is_checked`, `tests/groups.rs` | `1606932edc0a` |
| M77 | When not advertising `capabilities.calls`: refuse to create a `call` channel… | Done | `src/discovery.rs`; `tests/calls_gate.rs::a_call_channel_cannot_be_created`, `tests/calls_gate.rs::every_call_command_is_an_unsupported_standard_command`, `tests/calls_gate.rs::every_call_route_is_not_found`; decision 0028 | `504972d3170f` |

### Provider SHOULD

| ID | Item | Status | Evidence | Spec text |
|---|---|---|---|---|
| S1 | Include the caller's `membership` in `GET /api/groups/{groupId}` for a signed… | Done | `src/groups/routes.rs` (`private, no-cache`); `tests/groups.rs` | `503014fe7d3e` |
| S2 | Not mark attachments publicly cacheable unless all their messages are… | Done | Attachments are served `Cache-Control: private` (`src/media/`; `tests/media_serve.rs::an_attachment_is_served_unsigned_with_every_required_header`). The sweeper removes a local upload within minutes once no message version, avatar or reaction image of its uploader references it (`src/media/refs.rs`, `src/media/sweep.rs`; `tests/media_refs.rs`, `tests/media_refs_holders.rs`; decision 0029). There are no group avatars or provider icon to reference one | `27a9d35edfc9` |
| S3 | Serve attachments from an origin other than that of the… | Done | Attachments come from a host that serves no client: the console has its own host (`ADMIN_BASE_URL`), `src/hosts.rs` keeps each host to its own surfaces, and `MEDIA_BASE_URL` can give attachments a host of their own (`tests/hosts.rs::the_domain_serves_the_api_and_moves_the_old_console`, `tests/media_serve.rs::a_separate_media_host_serves_attachments_and_nothing_else`; decisions 0005, 0029). A single-host setup (console on `DOMAIN`) is for local development only | `0e680a4fdb6d` |
| S4 | Give `article` messages a longer edit window than chat, or… | Done | `edit_window` in `src/messages/mod.rs` (articles have none); `tests/messages_edit.rs` | `e0c65820ebf5` |

### Provider MAY (optional)

| ID | Item | Status | Evidence | Spec text |
|---|---|---|---|---|
| Y1 | Maintain and share a known-providers list at `GET /api/providers`, and… | Done | `src/discover/`; `tests/known_providers.rs::an_unshared_list_is_403_and_advertised_as_unshared`, `tests/known_providers.rs::verified_remote_signers_teach_the_list_their_providers`, `tests/known_providers.rs::denied_peers_are_never_recorded_or_listed`; decision 0034 | `53464e571245` |
| Y2 | Compile a discovery feed at `GET /api/discover` from discoverable channels… | Done | `src/discover/`; `tests/discover.rs::only_channels_discoverable_at_both_tiers_and_readable_are_shown`, `tests/discover.rs::known_providers_feeds_add_pointers_to_their_own_channels_only`, `tests/discovery_cors.rs`; decision 0034 | `5a349b543df5` |
| Y3 | Offer guest upgrade via `/api/me/claim` (subject to the registration mode,… | In progress | Session `optional-items` (guest accounts) | `c3b353f3c722` |
| Y4 | Offer a notification feed with mentions (answering `seen` or `read`… | Done | `src/notifications/`, `src/push/`; `tests/notifications_feed.rs`; decisions 0023, 0024 | `b30e960d8945` |
| Y5 | For Web Push subscriptions: reject a denied host with `403`… | Done | `src/push/routes.rs`, `src/push/store.rs`; `tests/push.rs`, `tests/push_takeover.rs` | `ede987c11126` |
| Y6 | For Web Push sends: before every send attempt, retries included,… | Done | `src/push/deliver.rs`, `src/push/queue.rs`; `tests/push_checks.rs`, `tests/push_delivery.rs` | `05dc210f001d` |
| Y7 | For Web Push payloads: show a remote author as the… | Done | `src/push/preview.rs` (unit tests there) | `b5c06c1b80c4` |
| Y8 | Embed DM reactions inline in DM history (§7.4) | Done | `src/dms/inline.rs`, `src/messages/store_reactions.rs`; `tests/dms_reactions.rs::history_carries_each_message_s_reactions_by_time`; decision 0036 | `5ad69386f4d5` |
| Y9 | Support DM reactions with the §7.1 checks and no-op rules:… | Done | `src/dms/edits.rs`, `src/messages/scoped_reactions.rs`; `tests/dms_reactions.rs`; decision 0036 | `4053ad90a2f1` |
| Y10 | Support DM edits and deletes by the original author only… | Done | `src/dms/edits.rs`; `tests/dms_edits.rs`; decision 0036 | `93b6710be036` |
| Y11 | Support DM typing for any participant (no `post` grant), answering… | Done | `src/dms/live.rs`, `src/ws/message_commands.rs`, `src/ws/typing.rs`; `tests/dms_ws.rs::typing_goes_as_far_as_the_recipient_s_consent`; decision 0036 | `45b1b2a5d8ce` |
| Y12 | Support DM replies: reject (`400`) a `reference` whose `type` is… | Done | `src/dms/send.rs`, `src/dms/read.rs`; `tests/dms_send.rs::replies_name_a_parent_here_or_on_a_participants_provider`; decision 0036 | `03fed5571d8c` |
| Y13 | Keep read markers and unread counts by message id, with… | Done | `src/read_markers/`, `src/read_markers/scopes.rs`; channel scopes: `tests/read_markers.rs`, `tests/read_marker_counts.rs`; DM scopes: `tests/dms_markers.rs`; decisions 0022, 0036 | `ae977d2fb4b2` |
| Y14 | Host calls (§9): advertise `capabilities.calls` (§9.1); bind each participation to… | Done | Channel calls in `mesh` and, behind `CALLS_SFU_ENABLED`, `sfu` with simulcast and its egress limits: `tests/calls_sfu_egress.rs::sfu_is_advertised_only_when_switched_on`. Direct calls advertised and hosted: `tests/calls_live.rs::discovery_advertises_mesh_once_switched_on_with_an_ice_provider`, `tests/calls_direct.rs`; decision 0028 | `3499b6d9fcdd` |
| Y15 | For call signalling: deliver a `call.signal` only to the participant… | In progress | Session `calls` | `b2d93a9df701` |
| Y16 | For call state: keep the §9.5 participant flags, refuse a… | In progress | Session `calls` | `9046974e2cc1` |
| Y17 | For channel calls: carry the `call` summary on every `call`… | In progress | Session `calls` | `479519958238` |
| Y18 | For direct calls (advertising `directCalls` and `ringSeconds`): host a call… | Done | Ringing gated by DM consent and blocks, `call.ring` on authenticate, decline, miss, cancel, the ring limit and the snapshot route: `src/calls/ringing.rs`, `src/dms/ring.rs`; `tests/calls_direct.rs::a_ring_is_delivered_and_answered`, `tests/calls_direct.rs::a_connection_authenticating_mid_ring_is_rung_once`, `tests/calls_direct_gate.rs::refused_callers_cannot_ring_and_cannot_tell_why`; the ring, missed and ring-ended pushes and the `missedCall` entry, only where the DM would be delivered: `src/calls/notices.rs`, `src/calls/notices_push.rs`; `tests/calls_direct_push.rs::a_missed_ring_stops_every_device_and_leaves_a_missed_call`, `tests/calls_direct_push.rs::a_ring_pushes_only_devices_with_no_live_connection`, `tests/calls_direct_push_gate.rs::a_refusal_after_the_ring_started_sends_nothing`; decision 0028, *Direct calls* | `fbbcf2462631` |
| Y19 | Support blocking (§6.8): advertise `capabilities.blocking`; keep blocks at `GET /api/me/blocks`… | In progress | Blocks, and their effects on contacts, privacy and notifications, done, and `capabilities.blocking` advertised: `src/blocks/`; `tests/blocks.rs`, `tests/blocks_races.rs`; `src/discovery.rs::blocking_and_dm_consent_are_advertised`; decision 0030. A block refuses DMs (`dm_refused`): `tests/dms_consent.rs::blocks_refusals_and_allow_decide_in_order`. The refusals of DM edits, reactions and typing come with them (session `dms-contacts`). A block refuses rings `dm_refused`, alike with every other refusal: `tests/calls_direct_gate.rs::refused_callers_cannot_ring_and_cannot_tell_why` | `0ecb13c93690` |
| Y20 | Support DM consent (§6.9): advertise `capabilities.dmConsent`; keep `GET`/`PUT /api/me/dm-settings` (full… | In progress | `dmConsent` advertised and `GET`/`PUT /api/me/dm-settings` served: `tests/blocks.rs::dm_settings_routes_are_served`, `tests/blocks.rs::dm_settings_store_keeps_each_users_preferences`. The delivery decision, message requests and their limit, `consent` in `DmConversation`, `dm.conversation` before `dm.message`, accept and decline, consent by pointer, by writing or by becoming contacts, and the same decision for edits, reaction adds and typing: `src/dms/gate.rs`, `src/dms/pointers.rs`, `src/dms/contacts.rs`, `src/dms/edits.rs`, `src/dms/live.rs`; `tests/dms_consent.rs`, `tests/dms_repair.rs`, `tests/dms_edits.rs`, `tests/dms_reactions.rs`, `tests/dms_ws.rs`; decisions 0030, 0036. No Web Push for a request, or after a decline or block: `src/dms/push.rs`; `tests/dms_push.rs`. Rings are gated the same way: `tests/calls_direct_gate.rs::a_caller_who_could_only_request_is_pending` | `b6a2b20ccb69` |

### Client MUST

| ID | Item | Status | Evidence | Spec text |
|---|---|---|---|---|
| C1 | Support Ed25519 request signing over the §4.4.2 canonical string (fresh… | N/A | Client duty. `ofscp-core` provides it to clients: `crates/ofscp-core/src/signing/client.rs`; the provider's own signed requests: M8 | `78a600d00666` |
| C2 | Never send a body on a `GET` or `HEAD` (§2.5) | N/A | Client duty. The provider's own outbound requests: M8 | `76d3910b7265` |
| C3 | Complete the WebSocket signed-challenge handshake before sending other commands (§7.1) | N/A | Client duty (see *Client items*) | `88b125aa0397` |
| C4 | Handle the registration-mode errors (`registration_closed`, `invite_required`) when registering or claiming… | N/A | Client duty (see *Client items*) | `08bd68c0b13b` |
| C5 | Keep a remote group's membership pointer on a `403` or… | N/A | Client duty (see *Client items*) | `afaceaf9404e` |
| C6 | Derive `dmId` per §7.4 (no sender copy is stored server-side) | N/A | Client duty. `ofscp-core` derives `dmId`: `crates/ofscp-core/src/dm.rs` | `e73a78d03039` |
| C7 | Key messages by (holding provider, `id`) and reply parents by… | N/A | Client duty (see *Client items*) | `7c818409ccad` |
| C8 | For remote channels, open the real-time WebSocket to the channel's… | N/A | Client duty (see *Client items*) | `88d4d2478e64` |
| C9 | Compose the home feed client-side by reading each followed channel… | N/A | Client duty (see *Client items*) | `6b0e27f2037c` |
| C10 | Support all message types or graceful fallback | N/A | Client duty (see *Client items*) | `0a1234741059` |
| C11 | On a channel or `dmId` listed in a `subscribed` ack's… | N/A | Client duty (see *Client items*) | `de3851317fc9` |
| C12 | Treat the `message.created` that answers a duplicate create (no `cursor`)… | N/A | Client duty (see *Client items*) | `0e4f5e6a5bb5` |
| C13 | Hold at most one copy of each message per provider,… | N/A | Client duty (see *Client items*) | `43f5527ebfdd` |
| C14 | Apply reaction events as state, never as count increments: keep… | N/A | Client duty (see *Client items*) | `167a784ac9be` |
| C15 | Set an avatar by uploading it to the home provider… | N/A | Client duty (see *Client items*) | `6dc42bfe0cd3` |
| C16 | Upload every attachment to the home provider, including for posts… | N/A | Client duty (see *Client items*) | `041352e45bbd` |
| C17 | Never sign an attachment `GET`, or the `GET` of a… | N/A | Client duty (see *Client items*) | `a265222e382b` |
| C18 | Render `text/plain` and CommonMark `text/markdown`, showing raw HTML in Markdown… | N/A | Client duty (see *Client items*) | `ee9c48f322b4` |
| C19 | Resolve `attachment:<id>` references against the message's own attachments, show unreferenced… | N/A | Client duty (see *Client items*) | `4cbe55930ebc` |
| C20 | Treat attachment metadata and files as untrusted, never opening a… | N/A | Client duty (see *Client items*) | `4ca9e041ecca` |
| C21 | When supporting calls: re-read a call's snapshot after connecting, reconnecting,… | N/A | Client duty (see *Client items*) | `73237daff4ee` |

### Client SHOULD

| ID | Item | Status | Evidence | Spec text |
|---|---|---|---|---|
| CS1 | Render metadata extensions when schemas known | N/A | Client duty (see *Client items*) | `aabb560cf6e0` |
| CS2 | Show a control character in a name as nothing or… | N/A | Client duty (see *Client items*) | `bcbb8106df20` |
| CS3 | Provide UX for tiers (access + discoverability) | N/A | Client duty (see *Client items*) | `0bb5cd2d3191` |
| CS4 | Handle federation latency + retries | N/A | Client duty (see *Client items*) | `5b4e91ab6935` |
| CS5 | Name the DM recipient in `to`, record a conversation pointer… | N/A | Client duty (see *Client items*) | `997dd1d495ac` |
| CS6 | Not load remote content a message body names, or the… | N/A | Client duty (see *Client items*) | `aea1fd6dbea7` |
| CS7 | Set `mentions` on messages that mention users (§5.3), and in… | N/A | Client duty (see *Client items*) | `24898a77997e` |
| CS8 | Record a membership pointer at the home provider after joining… | N/A | Client duty (see *Client items*) | `c285883a769e` |
| CS9 | Refresh an expired or failing attachment `url` by re-reading its… | N/A | Client duty (see *Client items*) | `b6b33af9be58` |
| CS10 | Re-subscribe to Web Push at start, and with the new… | N/A | Client duty (see *Client items*) | `3eadc2e17b24` |
| CS11 | Treat `dm_refused`, `dm_request_pending` and `contact_refused` as definitive answers, not retried… | N/A | Client duty (see *Client items*) | `811c028c27e0` |
| CS12 | Resolve crossing direct calls by the §9.7 glare rule, and… | N/A | Client duty (see *Client items*) | `cdffa0aafc76` |

## Client items

re-ofscp ships no OFSCP end-user client: the admin console signs in with admin accounts and never speaks OFSCP. So the client items do not apply to it. Where the provider itself acts as a client (fetching keys and discovery, forwarding, Web Push), its duties are M7 and M8, and it signs provider-to-provider requests as the provider-key item requires.

`crates/ofscp-core` is the shared protocol core that clients such as postrinch build on. It provides the pieces of C1 (signing) and C6 (`dmId`); the rest of the client rules are the consuming client's.
