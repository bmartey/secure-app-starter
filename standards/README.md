# Secure app standards

The development and security rules for a small web app with user accounts, written as one checklist so every new or upgraded app reaches the same level.

They come from a working, hardened app (FastAPI, SQLAlchemy, PostgreSQL, a plain HTML/CSS/JS front end, Docker and nginx), so the examples use that stack. The rules themselves apply to any stack: keep the behaviour, use your stack's own tools.

- **[MUST]**: every app.
- **[SHOULD]**: when the app has that feature.

To build with an AI coding agent, give it [AI_PROMPT.md](AI_PROMPT.md) and this file. Two-step sign-in is in full in [../passkeys/](../passkeys/README.md). The features every app should have are in [../app-template/](../app-template/APP_TEMPLATE.md); this file says how to make them secure.

Following these rules does not make an app certified against any standard. Section 15 says how to check it.

---

## 1. Accounts and sign-in

- [MUST] Passwords hashed with **bcrypt** or **Argon2id**. At least 8 characters, checked on the server, and not a common password.
- [MUST] Sign-in by e-mail. The **same message** for an unknown e-mail and a wrong password ("Incorrect email or password").
- [MUST] **Lockout:** 5 failures, then locked for 15 minutes (HTTP 423 with the minutes left). Check the lock **before** the password. Reset the counters only after the full sign-in (password and second step) succeeds. Audit `ACCOUNT_LOCKED`.
- [MUST] Deactivated users can't sign in (403), and every request checks again that the user is active.
- [MUST] Forgotten password: always answer "If that email exists, a link has been sent" (no account enumeration). A signed, single-use link, valid for **15 minutes**. Using it clears the lockout and the link.
- [MUST] After any password reset, **sessions started before it stop working** (`password_changed_at` on the user, compared with `iat` in the token).
- [MUST] Two-step sign-in with passkeys, as in [../passkeys/](../passkeys/README.md). Ship it switched off; the Super Admin turns it on.
- [SHOULD] A Super Admin can unlock, deactivate and edit users (unique e-mail, case-insensitive), reset a password (e-mail a 60-minute link, or set a temporary password that is never e-mailed) and reset MFA. The user gets an e-mail each time. Admins can't deactivate themselves or drop their own Super Admin role.
- [MUST] The first Super Admin is created on the first start only, with the password from an environment variable.

## 2. Sessions

- [MUST] The session token is in a cookie: **`HttpOnly`**, **`SameSite=Strict`**, **`Secure`** outside development, `Path=/`. Never in `localStorage`. Token claims: `sub`, `role`, `type=access`, `mfa`, `iat`, `exp`, `auth_time`.
- [MUST] **Idle timeout on the server** (`SESSION_IDLE_MINUTES`, default 30) and an absolute limit (`TOKEN_EXPIRE_MINUTES`, default 8 hours). The token lives for the idle time, capped at `auth_time` plus the absolute limit.
  - A middleware re-issues the cookie at most once a minute, only on successful (status below 400) signed-in requests, and sends `X-Session-Expires`.
  - `GET /api/auth/session` reports the expiry without extending it; `POST /api/auth/keepalive` extends it.
  - An idle sign-out is audited ("no activity for 30 minutes").
- [MUST] The browser tracks activity and sends a keepalive at most every 2 minutes while the user is active. 2 minutes before expiry it shows the app's own "Are you still there?" dialog with a countdown ("Stay signed in" / "Sign out now"). It checks `/api/auth/session` first, so activity in another tab counts.
- [MUST] Any 401 from the app's fetch wrapper (outside `/api/auth/`) returns to the sign-in screen with a message saying why.
- [MUST] Role checks run on the server for every route (in FastAPI, as dependencies such as `require_superuser`), never only in the menu. Data is scoped by role on the server: a user only ever sees their own organisation's records.
- [MUST] Sign-out deletes the cookie and is audited.

## 3. Web protections

- [MUST] **CSRF** protection on every state-changing request, sign-in and password reset included. Give the CSRF cookie the app's own name (for example `myapp_csrftoken`), so apps on the same host don't clash. Header `X-CSRFToken`.
- [MUST] **CORS** only for the app's own origins (`ALLOWED_ORIGINS`), with credentials allowed only for those.
- [MUST] **Security headers** on every response: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and a **Content Security Policy**: `default-src 'self'`, scripts only from the app (or named, pinned sources), `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`. Routes that need a stricter policy set their own (for example an e-mail preview: `sandbox; default-src 'none'`). Leave out `X-XSS-Protection`: it is obsolete.
- [MUST] **No inline JavaScript**: no `onclick=` and no `<script>` blocks in HTML. Wire events in the JS file, so the CSP needs no `unsafe-inline`.
- [MUST] **Escape everything** put into HTML (an `esc()` helper for `& < > " '`) whenever `innerHTML` is used. Prefer `textContent`.
- [MUST] **Rate limits** on sign-in (10 a minute), MFA steps (10 a minute), sending e-mail codes (3 a minute), creating users and keys (10 a minute), uploads (20 a minute), and anything else that sends e-mail.
- [MUST] API docs (`/docs`, `/openapi.json`) only in development.
- [MUST] Client IP: trust `X-Real-IP` or `X-Forwarded-For` **only** from the addresses in `TRUSTED_PROXIES`, and default that to the real proxy only. The proxy sets `X-Real-IP $remote_addr`. Never publish the app's port without the proxy in front. Use the same client IP everywhere, the audit log included.

## 4. Input and files

- [MUST] Every request body is a typed schema (in FastAPI, Pydantic) with validators: values from a reference list, lengths, e-mails.
- [MUST] Uploads:
  - an **allow-list** of extensions
  - a **size limit** checked while streaming (for example 10 MB; 413 when over)
  - a **check of the content's first bytes** against the type (415 if they don't match)
  - stored under a random name outside the web root
  - the original name trimmed to 200 characters
  - served back only through a route that checks the user may see it
- [SHOULD] **Submissions that can't be sent twice:** the browser sends a `submission_key`, and a unique index on `(owner, submission_key)` turns a double click or a retry into the same record.
- [SHOULD] **Edit history:** an edit needs a reason, increases a `version`, and saves a copy of the old record.

## 5. Audit log

- [MUST] `log_audit(user_id, ACTION, detail, db, request)` on **every** action that changes something or touches security: sign-in, failed second step, lockout, sign-out, creating, changing or deactivating a user, password reset, MFA changes, settings changes, API keys, records created, edited or changed in status, exports.
- [MUST] The detail says who, what and **before → after** for settings and user changes, and includes the client IP.
- [MUST] Never put passwords, codes, tokens, keys or full credentials in the audit log or the app's logs.

## 6. Secrets

- [MUST] All secrets come from the environment (a `.env` that is never committed, and a `.env.example` with placeholders only). `SECRET_KEY` long and random.
- [MUST] Secrets are stored **hashed** (passwords: bcrypt or Argon2id; API keys, backup codes, e-mail codes, device tokens: SHA-256 or HMAC) or **encrypted** if they must be read back. Show a new key or code **once**.
- [MUST] Compare secrets in constant time (`hmac.compare_digest` or your stack's equal).
- [MUST] Emergency switches (for example `MFA_EMERGENCY_DISABLE`) are environment variables, logged at start-up and shown in the admin pages while on.
- [MUST] The app refuses to start when a required secret is missing or too short.

## 7. Cryptography and post-quantum readiness

- [MUST] TLS 1.3 at the edge; TLS 1.0 and 1.1 off; TLS 1.2 only as a fallback, with ECDHE and AES-GCM.
- [SHOULD] Hybrid post-quantum key exchange at the edge. nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1;` on an image whose OpenSSL is **3.5 or newer** (check with `nginx -V`), or Traefik built on Go 1.24 or newer.
- [MUST] Session and JWT signing: HS256 with a `SECRET_KEY` of **at least 32 random bytes**. Never accept the algorithm from the token's header.
- [MUST] No MD5 or SHA-1 for anything to do with security.
- [SHOULD] Data that must be read back and kept for years: **AES-256-GCM** (or ChaCha20-Poly1305) with a separate key from the environment. Fernet (AES-128) is fine for short-lived secrets such as authenticator-app seeds.
- [MUST] Backups that hold personal data or `.env` files are encrypted with AES-256 before they leave the server.
- [SHOULD] TLS with certificate checks on every connection that leaves the server (SMTP, outside APIs, remote databases). Plain connections inside one Docker network are listed and accepted on purpose.
- [SHOULD] Algorithm choices live in configuration, so they can be changed without rewriting the app. Keep a list of the app's encryption and what each part needs to become quantum-safe.
- [NOTE] Passkeys (WebAuthn, ES256) are not quantum-safe, but there is no post-quantum option yet. Keep them and look again each year.

## 8. Logging, errors, patching and AI features

- [MUST] Log security events (sign-in success and failure, MFA and password changes, role changes, admin actions, exports, bursts of 403s) with who, what, when and the result. Never passwords, tokens, one-time codes or session ids.
- [MUST] Alert a person on repeated failed sign-ins, lockouts, new admins and large exports. An e-mail to the admins is enough.
- [MUST] Security checks fail closed: an error in sign-in, permission, MFA, CSRF or signature code denies access. One global handler returns a general error, with no stack traces in production.
- [MUST] A timeout on every outgoing call (SMTP, LDAP, outside APIs).
- [MUST] Patch deadlines: a vulnerability that is being exploited (on the [CISA KEV list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)) and reachable from the internet: 3 days. Critical or high and reachable: 14 days. Others: 30 days.
- [MUST] Pin images and dependencies (lockfiles, image tags or digests). Never `latest` in production.
- [MUST] AI features, if any: the model's output is untrusted; tools run with the requesting user's permissions; anything with side effects needs a confirmation that shows the real action; limits on cost and use per user; no secrets in prompts. Check against the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and the OWASP Top 10 for Agentic Applications.

## 9. Machine access (API keys)

- [SHOULD] A separate read-only API (for example `/api/v1/*`) for other systems, signed in with an **API key** (`Authorization: Bearer` or `X-API-Key`), never the user cookie.
- [SHOULD] Key format `prefix_lookupid_secret`, with only the hash stored. Optional **expiry**, **IP allow-list** and scope (for example one organisation). Record when, from where and how often it was used. A key must be revoked before it can be deleted (409 otherwise).
- [SHOULD] An admin page lists active and revoked keys and shows ready-to-run test commands.

## 10. E-mail

- [SHOULD] One `send_email()` that writes an **e-mail log** row first, then sends in the background, with the status Queued, Sent, Failed or Skipped (with the reason, for example "SMTP not set up").
- [MUST] E-mails that carry a secret (reset links, sign-in codes) keep no copy of the body and can't be sent again.
- [MUST] HTML-escape user data in e-mails. Security notices say what happened and who to contact.
- [SHOULD] An **e-mail settings page** for the Super Admin: host, port (from an allow-list such as 25, 465, 587, 2525), STARTTLS, SSL or none, user name, password, and the sender's address and name.
  - The password is **encrypted** with its own key, never sent back to the browser or logged; left blank, it stays as it is.
  - Signing in to an SMTP server without encryption is refused.
  - The server's `.env` settings apply when nothing is saved.
  - Certificates are checked, and header fields refuse line breaks.
  - "Send test e-mail" shows the server's answer with the password masked, and writes an e-mail log row and an audit row.

## 11. Database and start-up

- [MUST] A tuned connection pool (in SQLAlchemy: `pool_pre_ping=True`, `pool_size`, `max_overflow`).
- [MUST] **Migrations that are safe to run again** at start-up (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS ...`), run under a database lock (a PostgreSQL advisory lock) so several workers don't migrate at once. Seed data only when the tables are empty. Or use Alembic.
- [MUST] Times stored in UTC and shown with the time zone.
- [MUST] Unique constraints in the database for things that must be unique (e-mails, credential ids, submission keys), not only checks in code.

## 12. Deployment

- [MUST] Production image: a slim base, a **non-root user**, a production server (for example gunicorn with uvicorn workers), logs to stdout.
- [MUST] A reverse proxy (for example nginx) in front, with HTTPS, passing on the real client IP.
- [MUST] `GET /api/health` for monitoring, with no secrets or database detail.
- [MUST] `ENVIRONMENT=development` only on your own computer (it relaxes the `Secure` cookie and turns on the API docs).
- [MUST] Static files carry a version (`app.css?v=N`, `app.js?v=N`), increased on every front-end change.

## 13. Front end

- [MUST] One fetch wrapper (`api()`): JSON, the CSRF header, and the server's `detail` turned into a readable error.
- [MUST] The app's **own dialogs** for every confirmation and notice: `role="alertdialog"`, closed with Escape or the backdrop, focus kept inside and returned afterwards, Cancel focused for dangerous actions. Never `window.confirm` or `alert`.
- [MUST] Short notices ("toasts") for results. Buttons disabled while their request runs.
- [MUST] Labels on every field (`<label for>`), everything reachable with the keyboard, usable at narrow widths. Conforms to WCAG 2.2 Level AA (see [../app-template/](../app-template/APP_TEMPLATE.md), section 10a).
- [SHOULD] Dangerous actions say what will happen and whether it can be undone, with a red button.

## 14. Documentation

- [MUST] `README.md` (how to run and configure it, every environment variable), a developer guide (structure, how to add a feature, rules such as "no inline JavaScript"), `API.md` for the machine API, and guides for features such as MFA.
- [SHOULD] A user manual and a short summary for managers.

## 15. Testing and checking

- Test every change: an automated API test (throwaway data, removed afterwards, e-mails mocked) **and** a check in a real browser.
- Automated tests for at least: lockout, CSRF rejection, role checks (403), rate limits (429), upload type, size and content, a password reset ending older sessions, the idle timeout, and audit rows being written.
- Run a secret scanner (for example gitleaks), a dependency and image scanner (for example Trivy) and a code scanner (for example Semgrep or CodeQL) before every release.
- Check the live site from outside: headers, TLS, cookies and DNS. [External Security Check](https://github.com/bmartey/external-security-check) does this read-only.
- For a fuller baseline, assess the app against [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) Level 2. Write "assessed against", never "certified".
- If your organisation follows ISO/IEC 27001:2022 or the NIST Cybersecurity Framework 2.0, list which of these rules meet which of its controls. That list helps an audit; it is not a certificate.
- Sign-in rules can also be checked against [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html), the widely used guide for passwords, two-step sign-in and sessions.

## 16. Mistakes worth avoiding

These were found in the app these rules came from. New apps should not repeat them.

| Mistake | Do this instead |
|---|---|
| A fixed 8-hour session with no idle timeout | Idle timeout on the server plus an absolute limit (section 2) |
| An expired session only shows an error notice | On any 401, clear the page and show the sign-in screen with "Your session has ended" |
| The audit log records the proxy's address | Use the same trusted-proxy client IP as the rest of the app |
| `TRUSTED_PROXIES` defaults to every Docker range, so a client that reaches the app directly can fake its IP | Default to the real proxy only, and never publish the app's port without the proxy |
| Changing your own password does not ask for the current one | Ask for the current password, and audit it with the client IP |
| `X-XSS-Protection` is still sent | Leave it out and rely on the CSP |
