# Prompt: add passkey two-step sign-in to an app

Copy everything below the line into Claude Code, Codex, Gemini CLI, Cursor, Copilot or another AI coding agent. Point it at [README.md](README.md) in this folder and the [reference](../reference/) folder. Fill in the `<...>` blanks first.

---

You are adding passkey (WebAuthn) two-step sign-in to this app, following a design that is already built and tested in another app. The full design is in `passkeys/README.md`, and working code is in `reference/` (`mfa_helpers.py`, `routes_fastapi.py`, `passkey_browser.js`). Treat those as the specification: keep the same flow, rules, table names, route names, cookie names, audit actions and error messages unless this app's stack forces a change. Tell me about any change before you make it.

**About this app**
- App name (shown in passkey prompts and authenticator apps): `<APP NAME>`
- Stack: `<for example FastAPI + PostgreSQL / Laravel + MySQL / Express + MongoDB>`
- How sessions work today: `<for example JWT in an HttpOnly cookie / server session / bearer token>`
- Addresses: local `<http://localhost:PORT>`, staging `<https://...>`, live `<https://...>`
- Roles that can be required to use MFA: `<roles>`
- Methods to build: passkey (required), backup codes (required), remembered devices (required), authenticator app `<yes/no>`, e-mail codes `<yes/no>`
- Existing audit log function: `<name>`; e-mail sender: `<name>`; rate limiter: `<name or none>`

**Rules you must keep**
1. Password first. If the user has MFA methods, answer `{mfa_required, methods, remember_days}` and set a 5-minute `HttpOnly`, `SameSite=Strict` `mfa_pending` cookie on path `/api/auth`. No session yet.
2. Passkey challenges: made by the WebAuthn library, stored on the server, valid 5 minutes, single use, marked used before checking, one live challenge per user and purpose.
3. The RP ID and origin come from configuration (`PORTAL_URL`, optionally `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN`), never from the request. IP addresses are not supported.
4. Store only the public key, credential id (unique), sign count, transports, name and dates. Update the sign count and last-used date on every successful sign-in. Look passkeys up by credential id AND user id.
5. A wrong second step counts toward the same lockout as a wrong password (5 tries, 15 minutes) and is audited `MFA_FAILED`. The lockout counters reset only after the second step passes.
6. The session token carries `mfa: true/false` and optionally `scope: "mfa_enrol"`. Normal routes refuse the enrol scope, and refuse `mfa=false` sessions once MFA is required for that user and they have a method (or their grace period is over). Only the MFA set-up routes, status and sign-out accept the enrol scope.
7. Backup codes (10, shown once), e-mail codes and remember-device tokens are stored only as HMAC hashes keyed with the app's secret. Using a backup code is a conditional update, so it can't be used twice. Authenticator-app secrets (if built) are encrypted.
8. Super Admin policy (one settings row): methods on or off, required roles, grace days, remember days, reset per user. Safeguards: MFA can't be required with no method or no roles; the admin can't switch off every method they use; a 409 and a confirmation before switching off a method other users rely on; users can't remove their last method while MFA is required.
9. The emergency switch `MFA_EMERGENCY_DISABLE=true` turns the second step off.
10. Rate-limit every MFA route. Audit every action (README section 6, rule 14). Never log credentials, codes or tokens.
11. Use the app's own dialogs and styles, not `window.confirm` or `alert`.

**Order of work**
1. Read the app and tell me how sign-in, sessions, CSRF, the audit log, e-mail and the database work today. Show me your plan (files to change, new tables or columns, new routes) and wait for my OK.
2. Back-end helpers (port `reference/mfa_helpers.py`), then tables and migrations.
3. Session checks (`get_current_user` and `get_enrolling_user` or their equivalents), then the password step.
4. The second-step sign-in routes, then adding and removing passkeys, backup codes and remembered devices.
5. Super Admin policy and reset.
6. Front end: the `reference/passkey_browser.js` helpers, the second step at sign-in, a My Security page, the backup-codes dialog and the admin Security page.
7. A user guide (`MFA.md`): how to add a passkey, what to do if you lose your device, admin reset, the emergency switch.
8. Run the test checklist in README section 9 (manual and automated) and report the results honestly.

Do not change unrelated code. Do not put secrets in code or logs. Ask before anything you're unsure about.
