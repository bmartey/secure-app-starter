# Secure app starter

[![Tests](https://github.com/bmartey/secure-app-starter/actions/workflows/tests.yml/badge.svg)](https://github.com/bmartey/secure-app-starter/actions/workflows/tests.yml) [![Code: MIT](https://img.shields.io/badge/Code-MIT-blue.svg)](LICENSE) [![Guides: CC BY 4.0](https://img.shields.io/badge/Guides-CC%20BY%204.0-lightgrey.svg)](LICENSE-DOCS) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bmartey/secure-app-starter/badge)](https://scorecard.dev/viewer/?uri=github.com/bmartey/secure-app-starter)

Checklists and working code for building a small business web app properly from the first day: the features it needs, how to make them secure, and passkey two-step sign-in. Written in plain English, so you can follow them yourself or hand them to your AI coding agent as the specification.

They came from building and hardening several real apps with user accounts, roles, uploads, e-mail and personal data, and from the gaps found in them.

| Part | What it gives you | Start here |
|---|---|---|
| **App template** | What every app should have: roles, sign-in, settings, audit log, e-mail, backups and recovery targets, data protection, incident reporting, accessibility (WCAG 2.2 AA), go-live checklist | [app-template/APP_TEMPLATE.md](app-template/APP_TEMPLATE.md) |
| **Secure app standards** | How to make it secure: sessions and idle timeout, lockout, CSRF, CORS, headers and CSP, rate limits, uploads, secrets, cryptography and post-quantum readiness, logging, API keys, deployment | [standards/README.md](standards/README.md) |
| **Passkey two-step sign-in** | A complete design for passkeys, backup codes, remembered devices and an admin policy, with reference code (Python and browser JavaScript) | [passkeys/README.md](passkeys/README.md) |

**Contents**
- [Who it is for](#who-it-is-for)
- [How to use it yourself](#how-to-use-it-yourself)
- [How to use it with an AI coding agent](#how-to-use-it-with-an-ai-coding-agent)
- [The labels](#the-labels)
- [Standards it draws on](#standards-it-draws-on)
- [What's in the folders](#whats-in-the-folders)
- [Good to know](#good-to-know)

## Who it is for

- You build or look after web apps for an organisation, often alone or in a small team.
- You use an AI coding agent and want it to build to a clear standard instead of guessing.
- You want a list to check an existing app against before it goes live.

The examples use Python (FastAPI, SQLAlchemy, PostgreSQL), a plain HTML/CSS/JS front end, Docker and nginx. The rules apply to any stack: keep the behaviour, use your stack's own tools. The passkey guide lists libraries for Node.js, PHP, .NET and Java.

## How to use it yourself

1. **Planning a new app:** go through [APP_TEMPLATE.md](app-template/APP_TEMPLATE.md) and mark which sections apply. Everything marked [CORE] does.
2. **Building it:** follow [standards/README.md](standards/README.md) as you build each part. Section 15 lists the tests to write.
3. **Adding two-step sign-in:** follow [passkeys/README.md](passkeys/README.md) and start from the code in [reference/](reference/).
4. **Before go-live:** work through section 13 of the template and section 15 of the standards.

## How to use it with an AI coding agent

Each part has a prompt to paste into Claude Code, Codex, Gemini CLI, Cursor, Copilot or another agent. Agents should read [AGENTS.md](AGENTS.md) first.

| You want to | Use |
|---|---|
| Plan a new app, or check an existing one against the template | [app-template/AI_PROMPT.md](app-template/AI_PROMPT.md) |
| Build an app to the standards, or upgrade one (gap report first) | [standards/AI_PROMPT.md](standards/AI_PROMPT.md) |
| Add passkey two-step sign-in | [passkeys/AI_PROMPT.md](passkeys/AI_PROMPT.md) |

A short version, if you just want to point your agent at the repository:

```
Read AGENTS.md and README.md in <this repository's folder>. Then read my app in <path> and give me a gap report
against app-template/APP_TEMPLATE.md and standards/README.md: every item as Met, Partly, Missing or Not applicable,
with the file and line and the fix. Do not change anything yet.
```

Every prompt asks the agent to plan or report first and wait for your OK before it changes anything.

## The labels

| Label | Where | Means |
|---|---|---|
| [MUST] | standards | every app |
| [SHOULD] | standards | when the app has that feature |
| [CORE] | app template | every app |
| [STD] | app template | most apps; leave it out only for a stated reason |
| [OPT] | app template | add it when the app needs it |

## Standards it draws on

| Standard | Used for |
|---|---|
| [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/), Level 2 | The security baseline every app is built to |
| [OWASP Top 10:2025](https://owasp.org/Top10/) | The most common web app risks, as a quick check |
| [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) | Passwords, two-step sign-in and sessions |
| [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) | Security headers and their values |
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) | Apps with AI features |
| [WCAG 2.2](https://www.w3.org/TR/WCAG22/), Level AA | Accessibility |
| [W3C WebAuthn](https://www.w3.org/TR/webauthn-3/) | Passkeys |
| [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) | Post-quantum key exchange at the edge |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Patch deadlines |
| [CycloneDX](https://cyclonedx.org/) | Software parts lists (SBOM) |
| ISO 22301 (ideas only) | Backup and recovery targets |
| [ISO/IEC 27001:2022](https://www.iso.org/standard/27001), [NIST CSF 2.0](https://www.nist.gov/cyberframework) | If your organisation uses one, map the rules to it (see the standards, section 15) |
| ISO/IEC 27035 (ideas only) | Handling cyber incidents |
| Data protection and incident reporting laws from many regions (examples) | The app template, sections 6 and 6a |

## What's in the folders

```
app-template/
  APP_TEMPLATE.md        what every app should have
  AI_PROMPT.md           plan a new app, or check one
standards/
  README.md              how to make it secure
  AI_PROMPT.md           build or upgrade an app to the standards
passkeys/
  README.md              passkey two-step sign-in: design, rules, test checklist, other stacks
  AI_PROMPT.md           add it to an app
reference/
  mfa_helpers.py         Python helpers: WebAuthn, authenticator app, codes, hashing (close to drop-in)
  routes_fastapi.py      data model, session checks, routes, admin policy (the shape, not drop-in)
  passkey_browser.js     browser helpers and flow (drop-in)
tests/
  check_links.py         checks the links between these files
  test_reference.py      runs the reference's lockout and session rules
  test_browser.js        checks every request goes through api() with the CSRF header
```

## Good to know

- Following these lists does not make an app certified or compliant with anything. Each part says how to check it, and how to word the result ("assessed against", "conforms to" only after the full check).
- The rules are written for any country. The laws named (from the EU, UK, US, Canada, Brazil, India, Africa and Asia-Pacific) are examples, not a full list, and they change. Check what applies where you and your users are, and take legal advice where it matters.
- The reference code was taken from a working app and trimmed. `routes_fastapi.py` shows the shape and needs adapting; read it before you copy it. The tests run its lockout and session helpers and its browser code, and check that the routes use them; the routes themselves can't run on their own.
- Standards change. Check the version of each one before relying on a detail here.
- A companion tool checks a live site from outside: [External Security Check](https://github.com/bmartey/external-security-check). Another one releases apps from your own computer: [Local Release Pipeline](https://github.com/bmartey/local-release-pipeline).

## Related tools

- **Use it with an AI agent:** [Agent Skills](https://github.com/bmartey/agent-skills) has a `secure-app-review` skill for this tool. In Claude Code: `/plugin marketplace add bmartey/agent-skills`, then `/plugin install agent-skills@agent-skills`.

More small open tools by the same author:

- [AI Memory Starter Kit](https://github.com/bmartey/ai-memory-starter-kit): a memory for your AI coding assistant that lasts between chats
- [External Security Check](https://github.com/bmartey/external-security-check): a read-only outside check of a live website
- [Local Release Pipeline](https://github.com/bmartey/local-release-pipeline): CI, staging and release for small web apps, from your own computer
- [Clean GitHub Copy](https://github.com/bmartey/clean-github-copy): publish a clean, general copy of a private project
- [Agent Skills](https://github.com/bmartey/agent-skills): skills that let an AI coding agent run these tools for you
- [SSL Converter](https://github.com/bmartey/ssl-converter): convert certificates and keys between formats
- [Domain Search](https://github.com/bmartey/domain-search): find your hostnames and watch their certificates and uptime

## Contributing and security

See [CONTRIBUTING](.github/CONTRIBUTING.md). Report a rule or code that would make an app less safe privately, as in [SECURITY](.github/SECURITY.md).

## Licence

Two licences, one for the writing and one for the code:

| What | Licence |
|---|---|
| The written guides in `app-template/`, `standards/` and `passkeys/` | [CC BY 4.0](LICENSE-DOCS): share and adapt them, including commercially, as long as you give credit |
| The code: `reference/`, `tests/`, `.github/` and the code examples inside the guides | [MIT](LICENSE) |

To give credit, a line like this is enough: *Based on [Secure App Starter](https://github.com/bmartey/secure-app-starter), CC BY 4.0.*

Releases up to v1.0.1 were published under MIT only.
