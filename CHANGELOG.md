# Changelog

All notable changes to this project are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- This changelog.
- An OpenSSF Scorecard check, with its badge in the README.
- Links to the related tools.

### Changed
- The written guides (`app-template/`, `standards/`, `passkeys/`) are now licensed CC BY 4.0 (see `LICENSE-DOCS`). The code stays MIT. Releases up to v1.0.1 remain MIT only.
- Dependabot now waits 7 days before proposing a new version (cooldown); security fixes still come at once.

## [1.0.1] - 2026-12-25

### Fixed
In the passkey reference code, found by a gap report against the starter's own standards:
- Sessions now have an idle limit, an absolute limit and are refused after a password change.
- Lockout after failed sign-ins and failed second steps uses the same helpers everywhere.
- Sign-in takes the same time for unknown e-mail addresses.
- Removing a passkey needs the account password, is written to the audit log and e-mails the user.
- Input size limits on the second-step and passkey requests.
- The browser helper sends the CSRF token and retries once with a fresh one.

### Added
- Automated tests for the reference code (`tests/test_reference.py`, `tests/test_browser.js`).

## [1.0.0] - 2026-12-25

First release: security standards, an app feature checklist and passkey two-step sign-in with reference code, written for you or your AI coding agent to build to.
