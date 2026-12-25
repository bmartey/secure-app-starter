# Prompt: build or upgrade an app to the secure app standards

Copy everything below the line into Claude Code, Codex, Gemini CLI, Cursor, Copilot or another AI coding agent, together with [README.md](README.md) from this folder (and the [passkeys](../passkeys/README.md) folder and [reference](../reference/) code if the app needs sign-in). Fill in the `<...>` blanks first.

---

This app must meet my secure app standards, in `standards/README.md`. Treat that file as the specification. Rules marked [MUST] apply to every app; [SHOULD] rules apply when the app has that feature. Section 16 lists mistakes to avoid: do it the better way described there.

**About this app**
- Name and purpose: `<...>`
- Stack: `<for example FastAPI + PostgreSQL / Laravel + MySQL / Express + MongoDB>`
- New or existing: `<new / existing at path ...>`
- Roles: `<for example Super Admin, Reviewer, Viewer>`
- Addresses: local `<...>`, staging `<...>`, live `<...>`
- Features: uploads `<yes/no>`, outgoing e-mail `<yes/no>`, API for other systems `<yes/no>`, two-step sign-in `<yes/no>`
- Idle timeout: `<30>` minutes; absolute session limit: `<8>` hours

**What to do**
1. **Gap report first.** Read the app (if it exists) and produce a table of every rule in sections 1 to 14: Met, Partly, Missing or Not applicable, with the file and line, and what you would change. Then wait for my OK.
2. Then fix in this order: secrets and configuration (including section 7: TLS, key lengths, encrypted backups) → sessions, idle timeout and roles → CSRF, CORS, headers and CSP, rate limits → sign-in, lockout, password reset → audit log → input checks and uploads → e-mail → API keys → migrations and start-up → deployment files → front end (fetch wrapper, 401 handling, the app's own dialogs, no inline JavaScript, escaping) → documentation.
3. Two-step sign-in: follow `passkeys/README.md` and the `reference/` code exactly.
4. Stack differences: keep the behaviour (status codes, messages, limits, audit actions) and use the stack's standard tools (for example Laravel's CSRF and throttle middleware, or helmet for Express). Tell me which you chose.
5. Tests: automated tests for lockout, CSRF rejection, role checks (403), rate limits (429), upload type, size and content, a password reset ending older sessions, the idle timeout, and audit rows written. Use throwaway data and remove it afterwards. Then tell me what to check in the browser.
6. Report honestly: what was done, what was tested, and what failed or was skipped.

**Never:** put secrets in code, logs, audit rows or the chat; weaken a security control to make something work; change unrelated code; use `window.confirm`, `alert` or inline JavaScript. Ask me when unsure.
