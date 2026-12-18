# Security requirements

Read this before touching auth, signing, the replay store, outbound requests, federation ingest, read access, notifications, DMs or article/media rendering. Each of these was a real bug in the spec or Forumall (the reference implementation), or a gap a by-the-letter implementation would ship. Code comments and decisions cite them by number.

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
