# Admin console: principles

Read this before touching admin accounts, sessions or `/api/admin/*`. The detailed design is `docs/decisions/0005-admin.md` (and 0029 *Hosts*).

- **Admins have their own sign-ins (decided).**
  - Admin accounts are a separate identity system from OFSCP users. They are not actors, are never federated, and never sign OFSCP requests.
  - Store them as their own type in `schema.rhype` (e.g. `Admin`), not as a flag on `User`.
  - An admin managing OFSCP users does not need, and should not use, an OFSCP account.
  - Suggested defaults, to confirm while building:
    - Argon2id password hashing.
    - A server-side session (an HttpOnly, Secure, SameSite=Strict `__Host-` cookie on the console's own host, `ADMIN_BASE_URL`), with CSRF protection on mutations.
    - TOTP or WebAuthn second factor.
    - Login rate-limiting and lockout.
    - A bootstrap path for the first admin (e.g. a one-time setup token from a jkbase secret).
- Role-based access *among admins* (e.g. owner / operator / read-only), distinct from OFSCP group roles.
- Every admin action goes through the server's admin API (`/api/admin/*`), authenticated by the admin session, never by OFSCP signatures, and is recorded in an audit log naming the admin.
