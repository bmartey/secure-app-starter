# App template: the features every app should have

A checklist of the features a business web app with user accounts needs, so every new app starts with them and every existing app can be checked against them. It came from the features four working apps had in common, and the gaps found in them.

This file says **what** to build. [../standards/](../standards/README.md) says how to make it secure, and [../passkeys/](../passkeys/README.md) covers two-step sign-in in full. To plan or check an app with an AI coding agent, use [AI_PROMPT.md](AI_PROMPT.md).

**Labels:**
- **[CORE]**: every app.
- **[STD]**: most apps; leave it out only for a stated reason.
- **[OPT]**: add it when the app needs it.

---

## 0. Default stack and layout [CORE]
- A suggested default: Python **FastAPI** and **PostgreSQL** (SQLAlchemy; Alembic, or start-up migrations that only add), a plain HTML/CSS/JS front end with no framework, and **Docker Compose**. Any stack works if it meets the rest of this list.
- Compose services: `app`, `db`, and a `worker` when there are background jobs. A health check on every service.
- `.env` for settings, with a `.env.example` (placeholders only). `.env` files, certificates, tests and scratch files are never shipped.
- A **production Dockerfile** that runs as a **non-root** user (for example `appuser`, UID 10001), with the code built into the image and no development tools.
- A **package lock with hashes** (for Python: `requirements.in` → `requirements.txt`, installed with `--require-hashes`).
- An `/api/health` endpoint that checks the database.
- `APP_BASE_URL` and `ALLOWED_ORIGINS` settings, so e-mail links and origin checks use the real address.
- Three copies: development, staging (its own settings, database copy and secrets, with outgoing e-mail and SMS off) and live.
- A reverse proxy (for example nginx) on live, with HTTPS, an allow-list for internal apps, rate limits and an upload size limit. The app's own port is bound to 127.0.0.1.
- A Git repository from day one, with `.gitignore` and `.dockerignore`.

## 1. Release, testing and operations [CORE]
- A repeatable release: tests and scanners, a staging copy that a person tests, then live, with a backup and a check that the live copy is what was tested. [Local Release Pipeline](https://github.com/bmartey/local-release-pipeline) does this from your own computer.
- Scanners in every release: secrets (for example gitleaks), dependencies and images (for example Trivy), code (for example Semgrep or CodeQL), with no critical or high findings. Upgrade vulnerable packages rather than accepting them.
- Automated tests from the start: roles, input checks, every security rule and the data protection actions. Tests use made-up data only.
- A seed script that creates made-up users and records for a **throwaway copy**, used for tests and screenshots.
- A small allowance (60 seconds) for clock differences on the token's issued-at time only; the expiry stays exact.
- A backup before every significant change (the app and a database dump).
- Versions on CSS and JS links (`?v=N`), increased on every front-end change.
- A deployment guide with the live paths, settings, proxy steps and recovery steps.

## 1a. Backup and recovery targets [CORE]
Ideas taken from ISO 22301 (business continuity); this is not a claim of certification.
- **Two targets agreed for each app** and written in its deployment guide: how much data may be lost (**RPO**) and how long the app may be down (**RTO**). Starting points to agree with the app's owner:

| App type | Data loss, at most | Back in service within |
|---|---|---|
| Public safety or incident reporting | 1 hour | 4 hours |
| Other live apps | 24 hours | 1 working day |

- The backup schedule must meet the target: a nightly dump can't meet 1 hour, which needs hourly dumps or database log archiving.
- Back up the database, uploaded files and settings. Keep one copy on another server, encrypted. Keep the encryption key apart from the backups; without it, encrypted settings can't be read.
- A failed or missing backup raises an alert.
- A **restore test** before go-live and every 6 months, on a throwaway copy: record the date, the time taken and whether both targets were met.

## 1b. Software parts list (SBOM) [CORE]
- Every release has a list of all its packages and versions in **CycloneDX JSON**, made from the production image with a pinned scanner, for example `trivy image --format cyclonedx --output <app>-<tag>.cdx.json <image>`. Apps without an image: `trivy fs` on the release folder.
- Kept with the release records, never on the public web server.
- When a new vulnerability is announced, scan the saved lists (`trivy sbom <file>`) to see which apps are affected.

## 2. Users, roles and access [CORE]
- **Role ladder:** Super Administrator > Administrator > working roles (specific to the app) > read-only. Add a **Data Protection Officer** role when the app holds personal data (see section 6).
- **Super Administrator rules:**
  - Only a Super Administrator creates, changes, resets or deactivates Administrators and Super Administrators.
  - Administrators can never promote themselves or change Super Administrators.
  - Nobody changes their own role or switches themselves off.
  - The last Super Administrator can never be removed.
  - Reserved for Super Administrators: settings that hold secrets (e-mail, SMS, gates), data protection, revealing keys, permanent deletion.
- **Deny by default on the server:** every route says who may call it. The menu also hides what a role can't use, but the server is what enforces it.
- **Scoping:** users see only their own organisation's, department's or branch's records, enforced in every query, details, maps, exports and dashboards included.
- **Deactivate instead of delete:** an Active or Inactive status on users and reference lists. Only a Super Administrator deletes permanently, and every deletion is audited with context.
- Local accounts always work. A company directory (Active Directory over LDAPS, Microsoft Entra ID) is [OPT] and must never be the only way in.
- Recovery written down: Forgot Password, and a command that resets a Super Administrator (one-time password, changed at the first sign-in).

## 3. Sign-in and sessions [CORE]
- A token in an **HttpOnly, Secure, SameSite** cookie, and a **CSRF token** on every state-changing request. On a CSRF failure the front end fetches a new token and tries once more.
- An idle timeout and an absolute session limit (settable by an admin), and a session check that does not extend the idle time.
- **Ending sessions:** a `session_version` (or `sessions_revoked_at`) increased when a user is deactivated, their role changes or their password changes. Plus a Super Administrator **"Sign everyone out"** button.
- **Lockout and rate limits:** failed sign-ins counted per account and per IP (for example 5 in 15 minutes), and limits on password change, reset and other sensitive routes.
- **Password rules** on every path (create, edit, admin reset, reset link, own change): at least 8 characters, not a common password, not a sequence or repeat, not the person's name or e-mail.
- Hashing: Argon2id or bcrypt.
- **Changing your own password** needs the current one, refuses the same one, signs out other sessions and issues a new one for this session.
- **Two-step sign-in [STD]:** passkeys first, then an authenticator app (QR set-up), then an e-mail or SMS code. Users add their own devices, and remove their own passkeys after entering their password again (audited, the user e-mailed). Only an admin resets a user's methods (admin password needed, audited, the user e-mailed). See [../passkeys/](../passkeys/README.md).
- The real client IP behind the proxy, only through `TRUSTED_PROXIES`.
- **A gate in front of the sign-in or kiosk page [OPT, for apps on public or shared networks]:** a shared user name and password (hashed), IP rate limits and blocks with a notice for blocked visitors, an allow-list, admin unblock and an activity log, a pass lifetime, a recovery switch in `.env`, and refused until its credentials are set.

## 4. Security headers and secrets [CORE]
- A CSP (no `unsafe-eval` where avoidable), `X-Content-Type-Options: nosniff`, `frame-ancestors`, `form-action`, Referrer-Policy, and Permissions-Policy (camera, microphone and location off unless used).
- A JSON content type on every API response; input is never reflected into HTML.
- Third-party JS and CSS **hosted by the app** (from checked package files), or with Subresource Integrity when a CDN can't be avoided.
- The app refuses to start (503) when required secrets are missing or too short.
- **Secrets in the database are encrypted** (AES-256-GCM with a key derived from `ENCRYPTION_KEY`, or Fernet) and **write-only**: never sent back to the browser. Changing a host or user name needs the secret typed again. A key-rotation script encrypts them again with a new key.
- No secrets in Git, documents, images or logs; a secret scanner in every release; the first admin password is never written to the log.

## 4a. Security baseline: OWASP ASVS 5.0, Level 2 [CORE]
- Every app is **built to [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) Level 2**, so gaps are found in design and not at the security check. Read the chapters that apply before building; V10 (OAuth and OIDC) and V17 (WebRTC) only when used.
- Sections 1 to 8 of this template cover much of it but don't replace it. Easily missed: input and business-logic limits (V2), file handling (V5), written access rules (V8), token checks (V9), security logging and failing closed on errors (V16).
- Record each chapter as Met, Partly, Not met or Not applicable. Level 2 gaps are fixed before go-live, or listed with a date and the owner's OK.
- OWASP does not certify apps: write "assessed against ASVS 5.0 Level 2", never "certified".

## 4b. Post-quantum readiness [STD]
- TLS 1.3 on, TLS 1.0 and 1.1 off; the hybrid key exchange **X25519MLKEM768** where the proxy's OpenSSL supports it (3.5 or newer).
- AES-256 for stored secrets; session tokens signed with HS256 and a random secret of at least 32 bytes.
- Algorithms and keys set in configuration with a key id, so they can be replaced without rewriting the app.
- The app's encryption is listed in its security document, with what each part needs to become quantum-safe.

## 5. Settings in the app [CORE]
- An **app settings page** for the Super Administrator, stored in the database and overriding `.env`:
  - only allow-listed settings can be saved; the database login, token keys, `ENCRYPTION_KEY` and the environment name stay in `.env` only;
  - the admin's password is needed to save or reset;
  - every change is logged, and the other Super Administrators get an e-mail and a notice;
  - rate-limited; a switch in `.env` (for example `APP_SETTINGS_LOCKED=1`) makes it read-only.
- Typical tabs: General (reference lists, which can be hidden or deactivated), E-mail (SMTP), SMS, Sign-in (passkeys, session hours, MFA), Gate, and Access switches (features on or off, time windows, grace days).

## 6. Data protection [STD; CORE when the app holds personal data]
Written to fit most data protection laws. Most follow the same ideas (a lawful reason, a notice, people's rights, security, breach reporting), so the features below cover them; the deadlines and details differ. Examples, not a full list:

| Region | Examples |
|---|---|
| Europe | EU GDPR, UK GDPR and the Data Protection Act 2018, Swiss FADP |
| Americas | US state laws such as California's CCPA/CPRA, and sector laws such as HIPAA; Canada's PIPEDA; Brazil's LGPD |
| Africa | South Africa's POPIA, Nigeria's NDPA 2023, Kenya's Data Protection Act 2019, Ghana's Data Protection Act 2012 |
| Asia-Pacific | India's DPDP Act 2023, Singapore's PDPA, Australia's Privacy Act 1988, Japan's APPI |

Check which apply where you and your users are (a law can apply because of where the users live, not where the app runs), and use the strictest deadline when more than one applies.
- **A data protection page** (Super Administrator and DPO): the controller's and DPO's details, and the breach contacts.
- **Privacy notice:** a built-in draft with [bracketed] parts to fill in. It can be edited, is saved as numbered versions (never deleted), and can be published only when no brackets remain. A public link on the sign-in page and wherever data is collected, and a short notice at the point of collection.
- **Breach procedure** in the app, which can be e-mailed to set people, plus a breach procedure document.
- **Data requests:**
  - find a person by phone number and lower-cased e-mail across every table. Store phone numbers in international [E.164](https://www.itu.int/rec/T-REC-E.164) form (`+` and country code), so local and international forms of the same number match;
  - confirm their identity first, then export (JSON, no secrets), correct, or erase or anonymise;
  - the person handling it types a confirmation (the reference or the e-mail);
  - a reference such as `DSR-YYYY-NNN`, due within the legal deadline (for example one month under the GDPR, 45 days under the CCPA), with the deadline in settings so it fits your law;
  - open records can't be erased;
  - the DPO asks and a Super Administrator approves an erasure.
- **Retention:** a period for each kind of record (0 = keep), with a preview count, a daily clean-up in the worker and a "Run clean-up now" button. The defaults change nothing until the DPO agrees.
- Every data protection action is audited.
- Collect as little as possible: no phone numbers in e-mails to staff, a location only when the browser shares it, no outside IP-lookup services.

## 6a. Cyber incident reporting [CORE]
Many laws require a serious cyber incident or personal-data breach to be reported within hours or days, and one event can need several reports. Examples, not a full list:

| Law or rule | Report |
|---|---|
| EU and UK GDPR | A personal-data breach to the data protection authority within 72 hours, unless it is unlikely to harm anyone |
| EU NIS2 Directive | An early warning within 24 hours and a notification within 72 hours (for the sectors it covers) |
| US SEC rules (listed companies) | A material cyber incident within 4 business days of deciding it is material |
| National cyber laws | They vary: for example, Ghana's Cybersecurity Act 2020 asks for a report to the national CERT within 24 hours of detection |

Find out which apply to you, and keep the contacts and deadlines in the incident procedure. ISO/IEC 27035 has good ideas for handling incidents.
- **Each app needs:**
  - a one-page incident procedure: who decides, who reports, the contact to report to, and when the clock starts;
  - a record of each incident: detected, reported, to whom, the reference, closed;
  - alerts for likely attacks (repeated failed sign-ins, lockouts, a new Super Administrator, changed secrets), so incidents are noticed;
  - audit and server logs kept long enough to investigate, with the server clock kept in time.
- Reports are sent by a named person, never automatically by the app or an AI agent.

## 7. Audit log [CORE]
- Every sign-in, failure, admin action, settings change, data protection action, export and deletion is recorded: who, what, which record, when and from which IP.
- It can be viewed and searched in the app.

## 8. Notifications and messages [CORE]
- **E-mail** through SMTP, using a **queue** worked by the background worker: retries, failed attempts, the last error, and a log page with retry and clear. Bodies encrypted at rest. Limits per address on e-mail that the public can trigger.
- **E-mail settings in the app** (Super Administrator), with a test-message button.
- **Notification bell [STD]:** the unread count in the top bar, the latest 20, checked once a minute; clicking one marks it read and opens the record; "Mark all as read". The person who acted is never notified; each audience sees only its own scope; kept 90 days. A failed notification never fails the action.
- E-mails to senior users about important events (updates, settings changes, alerts), and a daily summary where useful.
- **SMS [OPT]:** a provider chosen in settings, with a log, a daily limit per number, and one-time codes stored masked.

## 9. Background worker [STD]
- One worker for the e-mail queue, reminders and deadlines (for example an overdue rule, report reminders or an automatic end-of-day close), retention clean-up and pruning.
- Time rules are settings (grace days, cut-off times, start dates), not written into the code.

## 10. Screens and everyday use [CORE]
- The organisation's own branding (logo, favicon), and a design of its own rather than generic AI styling.
- **Side menu:** filtered by role, can collapse to icons on wide screens (the choice is remembered), slides out on phones, always the full page height.
- **Dashboard:** summary cards (each opens the filtered list) and charts with fixed heights.
- **The app's own dialogs only**, never the browser's `confirm`, `prompt` or `alert`. Dangerous actions have a red button with Cancel focused.
- **Notices ("toasts")** above dialogs, with errors shown longer. **Field errors:** the field and its label outlined in red, scrolled into view and cleared on edit; the server's validation errors shown on their fields.
- **Tables:** search and filters, pages, a scrolling area with a maximum height and headings that stay in view, reachable with the keyboard.
- Works on phones and tablets.
- Text set with `textContent` (no HTML injection).
- Versions on CSS and JS links (see section 1).

## 10a. Accessibility: WCAG 2.2 Level AA [CORE]
Every app should conform to **[WCAG 2.2](https://www.w3.org/TR/WCAG22/) Level AA**: all 55 Level A and AA criteria that apply, on every page and in every state (dialogs, errors, menus, phone width).

**Wording:** W3C does not certify apps, so never write "WCAG certified". Write "conforms to WCAG 2.2 Level AA" only after the full check below has passed; until then write "designed to meet WCAG 2.2 AA, check in progress". A report from an independent accessibility auditor is the nearest thing to a certificate.

**New in 2.2 (check these in every app; an app that met 2.1 can still fail them):**

| Criterion | Level | What it means |
|---|---|---|
| 2.4.11 Focus Not Obscured | AA | The focused item is never fully hidden behind sticky headings, the top bar, notices or the side menu (`scroll-padding`, `scroll-margin`) |
| 2.5.7 Dragging Movements | AA | Anything dragged (reordering, sliders, panning a map) also works with single clicks or taps |
| 2.5.8 Target Size (Minimum) | AA | Buttons, icons and row actions are at least 24 x 24 CSS pixels, or spaced enough for the exception; aim for 44 x 44 on phones and kiosks |
| 3.2.6 Consistent Help | A | Help or contact links sit in the same place on every page that has them |
| 3.3.7 Redundant Entry | A | Details already given in the same process are filled in or can be picked; typing again for security (a password, an erasure confirmation) is allowed |
| 3.3.8 Accessible Authentication | AA | Password managers and paste work on password and code fields (`autocomplete="current-password"`, `"new-password"`, `"one-time-code"`); no memory or puzzle test without another way in. Passkeys meet this |

**The rest of A and AA, as it applies to these apps:**
- **Structure:** `lang` on the page, a unique page title, one `h1` with headings in order, landmarks, a "Skip to main content" link. Native buttons, links and inputs before ARIA.
- **Keyboard:** everything works without a mouse, in a sensible order, with no traps and a visible focus outline. Dialogs keep focus inside, close on Escape and return focus. A closed side menu can't be reached with Tab.
- **Colour:** text contrast 4.5:1 (large text 3:1); controls, focus outlines and chart parts 3:1. Colour is never the only signal: statuses have text, and invalid fields have an error message as well as the red outline.
- **Forms:** a visible `<label for>` on every field, required fields marked, `autocomplete` on personal details, errors in text linked with `aria-describedby` and `aria-invalid`.
- **Announcements:** notices and results use `role="status"` (errors `role="alert"`) without moving focus. Important errors also stay on the page after the notice goes.
- **Time limits:** warn before the idle timeout and let the user extend it with one simple action (at least 20 seconds to respond). Write down why the absolute session limit is kept (security).
- **Zoom and phones:** usable at 200% zoom and at 320 pixels wide without sideways page scrolling (data tables and maps may scroll in their own area); works upright and sideways.
- **Images, charts and maps:** alt text on meaningful images, empty alt on decoration; every chart has its figures as text or a table; every map has a list; authenticator QR codes also show the set-up key.
- **Motion:** `prefers-reduced-motion` respected; anything that moves or refreshes by itself can be paused.
- **Documents:** HTML manuals, e-mails and PDFs given to users follow the same rules (PDFs tagged, with a title and language).

**How it is checked (all four are needed before saying "conforms"):**
1. **Automated:** axe-core with the tags `wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa` on every page and main state, run with the app's tests, with no violations. Automated tools find only part of the problems, so a clean run is not conformance.
2. **Keyboard and zoom:** each main task done with the keyboard only, then at 200% zoom and at 320 pixels.
3. **Screen reader:** each main task done by a person with a screen reader (for example NVDA, free on Windows).
4. **Record:** a table of the 55 criteria (Met, Not met or Not applicable, with evidence), updated after major screen changes.

## 11. Data in and out [STD]
- **Exports:** Excel for lists and reports, CSV where simpler, PDF for formal reports. Exports follow the same scoping as the screens and are audited.
- **Imports:** a CSV or Excel template to download, and a check report before anything is saved.
- **Uploads:** size and type limits, a guard against huge images (decompression bombs), stored outside the web root, served only through checked routes. Links can be accepted where large files are expected.
- **QR codes [OPT]:** passes, codes, authenticator set-up.
- **Maps [OPT]:** for example Leaflet with marker clusters, hosted by the app.

## 11a. AI features: OWASP Top 10 for LLM Applications [OPT; CORE when the app uses AI]
Use the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/), and the OWASP Top 10 for Agentic Applications when the AI can take actions.
- Text from users, files and web pages is data, never instructions.
- The AI gets only the access the signed-in user has. Anything that sends, changes or deletes needs a person's approval.
- AI output is untrusted: shown as text, and checked before it reaches the database, a command or a link.
- No secrets in prompts. Personal data goes to an outside AI service only after the DPO agrees, and the privacy notice says so.
- Limits on use and cost per user; AI actions audited; AI content labelled, with a person deciding anything important about someone.

## 12. Documentation [CORE]
- At the first release, and updated after changes: a user manual (HTML and PDF, with screenshots, by role), a short summary for managers, a security and data protection assessment, a breach procedure, a deployment guide and a cyber incident procedure.
- Manuals and procedures in short, plain sentences (for example the rules of [ASD-STE100 Simplified Technical English](https://www.asd-ste100.org/)).
- Screenshots from the throwaway copy with made-up data.
- A security check before go-live, a go-live checklist, and an outside check of public addresses.

## 13. Go-live items every app ends with [CORE]
- At least one Super Administrator on live (two where possible); the recovery steps tested.
- Secrets made new for live; nothing from development or the Git history.
- Privacy notice published, retention agreed, the real DPO account created.
- Production settings: production mode, secure cookies, `TRUSTED_PROXIES`, the base address and origins set and checked (for example with a Forgot Password link).
- Backups scheduled and a restore tested; only one set of scheduled jobs and workers (no double e-mails).
- The owner's staging test done and recorded.
- **Recovery targets agreed** and met by a timed restore test (section 1a).
- **SBOM saved** for the released version (section 1b).
- **ASVS Level 2 chapter table complete**, with no gaps that were not agreed (section 4a).
- **Cyber incident procedure in place**, with the reporter named and the contact checked (section 6a).
- Post-quantum readiness recorded (4b); AI checks done if the app uses AI (11a).
- **WCAG 2.2 AA check complete** (section 10a): all four checks done and the record saved; any criterion not met is fixed, or listed with a date and the owner's OK.
