# Contributing

Corrections, ideas and small fixes are welcome.

## Before you share anything

Never put details of a real app, site, organisation or person in an issue or a pull request. Use made-up names such as `myapp`.

## Suggest a change

1. For anything larger than a small fix, open an issue first so we can agree on it.
2. Fork the repository and make the change in a new branch.
3. Run the checks:

   ```
   python -I -m py_compile reference/mfa_helpers.py reference/routes_fastapi.py
   node --check reference/passkey_browser.js
   python -I tests/check_links.py
   ```

4. Open a pull request that says what changed and why. For a security rule, link the standard or source behind it.

## Keep it simple

- Plain words and short steps.
- Every rule says what to do, not only what to avoid.
- Never weaken a rule without saying why, with a source.
