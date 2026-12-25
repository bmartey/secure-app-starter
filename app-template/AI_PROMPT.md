# Prompt: plan a new app, or check an app, against the app template

Copy one of the prompts below into Claude Code, Codex, Gemini CLI, Cursor, Copilot or another AI coding agent, with [APP_TEMPLATE.md](APP_TEMPLATE.md), [../standards/README.md](../standards/README.md) and, if the app has sign-in, [../passkeys/README.md](../passkeys/README.md). Fill in the `<...>` blanks first.

## Plan a new app

---

I want to build `<what the app does, for whom>`. Read `app-template/APP_TEMPLATE.md` (what every app needs) and `standards/README.md` (how to make it secure).

1. Write a plan: the stack (the template's default unless I say otherwise), the roles, the main records and screens, and which template sections apply. For every [STD] item you leave out, and every [OPT] item you add, give the reason.
2. List the data the app will hold, and say whether section 6 (data protection) is [CORE] for it.
3. List the settings, the background jobs and the e-mails it will send.
4. Propose the order to build it in, with tests from the first step.

Show me the plan and wait for my OK before writing any code.

---

## Check an existing app

---

Read `app-template/APP_TEMPLATE.md` and `standards/README.md`, then read this app (`<path>`). Do not change anything.

Produce a table of every item in the template, section by section: Met, Partly, Missing or Not applicable, with the file and line that shows it, and what would close the gap. Put [CORE] gaps first, then [STD]. Then list the five changes that would matter most, with a rough size for each (small, medium, large). Say what you could not check from the code (for example the restore test or the screen-reader check).

---
