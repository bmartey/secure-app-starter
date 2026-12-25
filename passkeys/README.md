# Passkey two-step sign-in

Passkey (WebAuthn) two-step sign-in for a web app, written up so the same design can be added to other apps by hand or by an AI coding agent. It was built and tested end to end in a working FastAPI app.

Passkeys sit inside a wider MFA design: passkey, authenticator app, e-mail code, backup codes, remembered devices and a Super Admin policy. The passkey parts are required; the other methods are optional but share the same plumbing.

| File | Use it for |
|---|---|
| `README.md` (this file) | How it works, the rules and the test checklist |
| [AI_PROMPT.md](AI_PROMPT.md) | A prompt to paste into your AI coding agent |
| [../reference/mfa_helpers.py](../reference/mfa_helpers.py) | Python helpers (WebAuthn, authenticator app, codes, hashing). Close to drop-in. |
| [../reference/routes_fastapi.py](../reference/routes_fastapi.py) | Data model, session checks, sign-in and set-up routes, admin policy. The shape, not drop-in. |
| [../reference/passkey_browser.js](../reference/passkey_browser.js) | Browser helpers (base64url, create and get, error text) and the flow. Drop-in. |

---

## 1. The idea in one picture

```
Password step                      Second step                              Session
─────────────                      ───────────                              ───────
POST /api/auth/token  ──ok──►  user has MFA methods?
                                 ├─ no  ─► normal session (mfa=false)
                                 │         (+ grace / enrol-only rules if MFA is required)
                                 └─ yes ─► remembered device?  ─yes─► session (mfa=true)
                                            └─ no ─► {mfa_required, methods, remember_days}
                                                     + mfa_pending cookie (5 min, httponly,
                                                       samesite strict, path /api/auth)
                                                            │
             POST /api/auth/mfa/passkey/options ◄───────────┘  (challenge saved, 5 min, single-use)
             navigator.credentials.get(...)     (browser / phone / security key)
             POST /api/auth/mfa/verify {method:"passkey", credential, remember}
                    ├─ fail ─► counts toward the SAME 5-strikes/15-min lockout as the password
                    └─ ok   ─► access_token cookie with claim mfa=true (+ mfa_trust cookie if remember)
```

Adding a passkey (signed in, My Security page):
`POST /api/mfa/passkey/register/options` → `navigator.credentials.create(...)` → `POST /api/mfa/passkey/register/verify`
→ store **public key + sign count + transports + name** → first time only, issue 10 backup codes → upgrade the session to `mfa=true`.

## 2. Prerequisites

- **HTTPS on a real hostname** (staging and live). `http://localhost` is the only http address browsers allow.
- **Never an IP address.** WebAuthn refuses IPs (`SecurityError`). Users must open the app on the one configured address.
- **One address per environment.** A passkey is bound to the RP ID (hostname). Local, staging and live each need
  their own passkeys; a passkey made on staging does not work on live.
- Session in an **httponly, samesite=strict cookie** (or equivalent), CSRF protection on state-changing routes,
  a rate limiter, an **audit log**, and an email sender (for the reset notice and optional email codes).
- Python libraries used: `webauthn==2.2.0` (py_webauthn), `pyotp==2.9.0`, `segno==1.6.1`, `cryptography==51.0.1`.

Config (env):
```
PORTAL_URL=https://app.example.org       # RP ID and origin are derived from this
# WEBAUTHN_RP_ID=app.example.org         # optional override
# WEBAUTHN_ORIGIN=https://app.example.org
# MFA_EMERGENCY_DISABLE=true             # break-glass, see section 7
```

## 3. Data model (5 tables + user columns)

| Table | Key columns | Notes |
|---|---|---|
| `security_settings` (1 row, id 1) | mfa_enforced, mfa_roles (JSON), passkey_enabled, totp_enabled, email_enabled, grace_days (7), remember_days (0) | Created on first read with everything off |
| `mfa_passkeys` | user_id, **credential_id (unique)**, **public_key**, **sign_count**, transports, name, created_at, last_used_at | Public key only |
| `mfa_challenges` | user_id, purpose, value, expires_at, attempts, used | purpose: passkey_register / passkey_login / email_login / email_enrol. One live row per user+purpose |
| `mfa_backup_codes` | user_id, code_hash, used_at | HMAC of `user_id:code` |
| `mfa_trusted_devices` | user_id, token_hash (unique), user_agent, expires_at | HMAC of a random cookie token |
| `users` (add) | failed_attempts, locked_until, mfa_grace_until (+ totp_secret_enc, totp_pending_enc, totp_last_step, email_mfa if using those methods) | |

## 4. Endpoints

| Route | Who | Purpose | Rate limit |
|---|---|---|---|
| `POST /api/auth/token` | anyone | Password step; may answer `mfa_required` | 10/min |
| `POST /api/auth/mfa/passkey/options` | pending user (cookie) | Sign-in challenge | 10/min |
| `POST /api/auth/mfa/verify` | pending user | `{method, code?, credential?, remember}` | 10/min |
| `POST /api/auth/mfa/email/send` | pending user | Email a code (optional method) | 3/min |
| `GET /api/mfa/status` | enrolling user | Methods, passkey list, backup codes left, rp_id | |
| `POST /api/mfa/passkey/register/options` | enrolling user | Registration challenge | 10/min |
| `POST /api/mfa/passkey/register/verify` | enrolling user | `{credential, name}` | 10/min |
| `POST /api/mfa/passkeys/{id}/remove` | current user | Remove own passkey after entering the password again (not the last one if MFA is required); the user is e-mailed | 5/min |
| `POST /api/mfa/backup-codes` | current user | New 10 codes (old ones stop working) | 5/min |
| `POST /api/mfa/remembered-devices/forget` | current user | Forget all remembered browsers | |
| `GET/PUT /api/security/settings` | Super Admin | Policy | |
| `GET /api/security/mfa-users` | Super Admin | Per-user MFA state | |
| `POST /api/users/{id}/mfa/reset` | Super Admin | Wipe a user's MFA + email them | |

"Enrolling user" = a normal session **or** the limited `scope=mfa_enrol` session. "Current user" = full session only.

## 5. Session rules (the part most often got wrong)

- Session token claims, as in the standards (section 2): `sub`, `role`, `type=access`, **`mfa: true|false`**, `iat`, `auth_time`, `exp`, optional **`scope: "mfa_enrol"`**. A token with no `type`, or any other type, is refused.
- The token lives for the idle time (`SESSION_IDLE_MINUTES`, default 30), capped at `auth_time` plus `TOKEN_EXPIRE_MINUTES` (default 8 hours). `POST /api/auth/keepalive` extends it; `GET /api/auth/session` reports the expiry without extending it.
- A token issued before `password_changed_at` (with 60 seconds' allowance) is refused, and a password change also forgets remembered devices.
- Lockout: 5 wrong passwords or second steps, counted together, lock the account for 15 minutes (423, with the minutes left). When a lock runs out the count starts again. An unknown e-mail still costs one password check, so the reply time doesn't show which accounts exist.
- Every browser request, the second sign-in step included, goes through the one `api()` wrapper, so the CSRF header is always sent. On a CSRF failure it fetches a new token and tries once more.
- `get_current_user` (all normal routes): reject `scope=mfa_enrol`; reject `mfa=false` when `mfa_session_needs_mfa(user)`.
  So once MFA is required for a user who has a method set up (or whose grace period is over), any older session
  signed in without the second step gets 401 on its next request. During grace, users with no method keep working.
- `get_enrolling_user` (only MFA set-up routes, status, logout): accepts both.
- MFA **required** for a user = not break-glass AND enforced AND user's role in `mfa_roles` AND at least one method switched on.
- Required but nothing set up: first sign-in sets `mfa_grace_until = now + grace_days`. During grace → normal session +
  `mfa_setup_due` banner. After grace → `scope=mfa_enrol` session: only the My Security page works.
- Methods offered at sign-in = methods the user set up **that the Super Admin still has switched on**, passkey first,
  plus `backup` if they have unused backup codes.
- Lockout counters reset only in `finish_login`, i.e. after the second step passes, not after the password alone.

## 6. Security rules (keep all of them)

1. **Challenge:** random, generated by the library, stored server-side, **5 minutes**, **single use**, marked used
   **before** verifying (one try per challenge), one live challenge per user+purpose.
2. **RP ID and origin come from config**, never from the request's Host header.
3. **Verify** with the stored public key, expected challenge, origin and RP ID; **save the new sign count** and
   `last_used_at`. The library rejects a sign count that goes backwards (cloned authenticator).
4. Look the passkey up by `credential_id` **and** `user_id` (a valid passkey of user A must not sign in user B).
5. `exclude_credentials` on registration (no duplicate registrations); `credential_id` unique in the DB too.
6. `resident_key=preferred`, `user_verification=preferred`, `timeout=120000`, `require_user_verification=False`
   (the password was already checked; UV stays on where the device supports it).
7. Wrong passkey/code → `MFA_FAILED` audit + the **same** 5-strikes / 15-minute lockout as passwords.
8. Never log or store the credential body, codes, or tokens. Log the failure reason only.
9. Backup codes, email codes, trust tokens: stored as **HMAC (keyed with SECRET_KEY)**. Backup codes shown once.
   Backup code use is a **conditional update** (`where used_at is null`) so it cannot race.
10. TOTP secrets: **Fernet-encrypted** with a key derived from SECRET_KEY; reject a reused 30-second step.
11. `mfa_pending` and `mfa_trust` cookies: httponly, samesite strict, secure outside development, **path `/api/auth`**.
12. Users may only remove their own passkeys, and only after entering their password again (a wrong password counts toward the lockout). They are e-mailed and it is audited (`MFA_REMOVE`). They can't remove their last method while MFA is required (409). An admin can reset all of a user's methods (section 8).
13. Rate-limit every MFA route (table above).
14. Audit every action: `LOGIN_PASSWORD_OK`, `LOGIN` (with how: passkey / remembered device / ...), `MFA_FAILED`,
    `ACCOUNT_LOCKED`, `MFA_ENROL`, `MFA_REMOVE`, `MFA_BACKUP_CODES`, `MFA_FORGET_DEVICES`, `SECURITY_SETTINGS`, `MFA_RESET`.

## 7. Admin policy, safeguards and break-glass

Super Admin "Security" page: switch each method on/off, require MFA for chosen roles, grace days, remember-device days,
per-user table with **Reset**.

Safeguards on save (`PUT /api/security/settings`):
- 422 if requiring MFA with no method on, or with no roles.
- 422 if the change switches off **every method the admin uses themself** (stops self lock-out).
- 409 "N user(s) use only the method(s) you are switching off ... Confirm to continue" until the UI resends with
  `confirm_affected=true`.
- Turning enforcement off clears all `mfa_grace_until` so a later re-enable gives a fresh grace period.
- Audit with a `field: before -> after` list.

Reset a user: delete their passkeys, backup codes, challenges, trusted devices, TOTP and email flags, grace date;
audit `MFA_RESET`; email the user. Next sign-in they set up again.

**Break-glass:** `MFA_EMERGENCY_DISABLE=true` in the environment + restart → password-only sign-in, nobody is forced to
enrol. For when the admin loses every method. Remove it straight after; it is visible in `/api/mfa/status`.

## 8. UI pieces

- **Sign-in:** password step → second-step panel with one tab per method; passkey tab = one button
  ("Use your passkey"); optional "Remember this device for N days" checkbox; errors from `passkeyErrorText`.
  If the 5-minute pending window expired, go back to the password step.
- **My Security page:** list of passkeys (name, added, last used, Remove), "Add a passkey" modal with optional name,
  backup codes left + "Generate new", "Forget remembered devices", banner when setup is due/required.
- **Backup codes dialog:** shown once after the first method; Download / Copy; "I've saved them".
- Confirmations use the app's themed dialog (no `window.confirm`), danger tone for Remove.
- Hide the passkey option when `passkeysSupported()` is false. Show the RP ID on the page so users know which address to use.

## 9. Test checklist

Manual (real browser):
- [ ] Add a passkey on localhost; sign out; sign in with it. Audit shows `MFA_ENROL`, `LOGIN_PASSWORD_OK`, `LOGIN (Passkey)`.
- [ ] Add a second passkey on the same device → "already has a passkey" (InvalidStateError).
- [ ] Open the app by IP → passkey gives the friendly "usual address" message.
- [ ] Cancel the passkey prompt → "cancelled or timed out"; no session.
- [ ] Wait > 5 min after the password → "sign-in has expired", back to the password step.
- [ ] Backup code works once, second use fails; count shown.
- [ ] Remember device → next sign-in skips the second step; "Forget devices" brings it back.
- [ ] Super Admin: require MFA for a role → a user of that role who has a method but signed in without it gets 401; a user with no method sees the grace banner; after grace only My Security works.
- [ ] Remove the last method while required → 409. Switch off a method someone relies on → 409 confirm.
- [ ] Reset a user → their passkeys are gone, email sent, audit `MFA_RESET`.
- [ ] `MFA_EMERGENCY_DISABLE=true` → password-only; remove it again.

Automated, in this repository (`tests/test_reference.py` and `tests/test_browser.js`):
- [x] 5 failures → locked 15 minutes; one wrong attempt after the lock runs out → 401, not 423; 423 says the minutes left.
- [x] Session claims match the standards; a token with no type, or without `iat` or `auth_time`, is refused; idle timeout; keepalive never passes the absolute limit; a password reset ends older sessions.
- [x] Every request goes through `api()`, which sends the CSRF header, retries once on a CSRF failure and keeps the status.

Automated, in your app (software authenticator, e.g. an EC P-256 key generated in the test making real signatures):
- [ ] Replay the same assertion → rejected (challenge used).
- [ ] Forged signature → rejected, `MFA_FAILED` logged, counts toward lockout.
- [ ] Wrong origin in clientDataJSON → rejected.
- [ ] Credential of user A presented for user B → rejected.
- [ ] 5 wrong second steps → 423 locked 15 minutes.

## 10. Porting to other stacks

Keep the **design** (sections 1-7) identical; swap the libraries. Suggested libraries (general guidance, **not tested
here**; check versions and docs before use):

| Stack | WebAuthn server library | TOTP |
|---|---|---|
| Python (FastAPI/Flask/Django) | `webauthn` (py_webauthn) - **used and tested** | `pyotp` - **used** |
| Node / Express / Next.js | `@simplewebauthn/server` (+ `@simplewebauthn/browser` optional) | `otplib` |
| PHP / Laravel / plain PHP | `web-auth/webauthn-lib` or `lbuchs/WebAuthn` (Laravel: `laragear/webauthn`) | `pragmarx/google2fa` |
| .NET | `Fido2.AspNet` (fido2-net-lib) | `Otp.NET` |
| Java / Spring | `webauthn4j` or Yubico `java-webauthn-server` | `java-otp` / `GoogleAuth` |

The browser file `../reference/passkey_browser.js` works with any server that sends/accepts standard base64url JSON.
If the server library offers its own browser helper, use either, not both.

**WordPress sites:** don't hand-build this. Use a maintained plugin.

## 11. Using this with an AI coding agent

1. Open the target app in the agent.
2. Give it [AI_PROMPT.md](AI_PROMPT.md) and point it at this folder and `../reference/`.
3. Fill in the blanks at the top of the prompt (app name, stack, the address of each environment, roles).
4. Ask it to **plan first** and show you the plan, then build in the order in the prompt, then run the checklist in section 9.
5. Back up the app (or commit) before it starts.
