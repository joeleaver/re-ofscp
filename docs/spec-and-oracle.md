# The OFSCP spec, Forumall, and the OFSCP oracle

Read this before building against the spec, or when a protocol question is not answered by it.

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
    - Still open (checked 2026-12-17): [lost-conn/ofscp#10](https://github.com/lost-conn/ofscp/pull/10) (actor identity is `(handle, domain)`). We implement it regardless; see security requirement 1 in `docs/security-requirements.md`.
  - Where the spec is still ambiguous, choose the conservative, interoperable reading. Write the choice down in `docs/decisions/`, and propose a spec PR rather than diverging silently.
- **Reference implementation:** Forumall, at `~/dev/forumall` (a worktree is at `~/dev/forumall-wt`), upstream `lost-conn/forumall`. It's in Bun/TypeScript. Use it to check wire behaviour and to interoperate-test against. It's a reference, not a template, and it has known bugs; see `docs/security-requirements.md`.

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

When the work exposes a spec gap, open a spec PR on `lost-conn/ofscp` from the `joeleaver/ofscp` fork. You only have read access upstream.
