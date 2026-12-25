"""Tests for the reference code's lockout and session rules (standards sections 1 and 2).

    python -I tests/test_reference.py

Needs only Python 3.11+: the helpers tested here use no packages. The routes file is an excerpt that
cannot run on its own, so it is checked for the right calls instead.
"""
import importlib.util
import os
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
os.environ.pop("SESSION_IDLE_MINUTES", None)
os.environ.pop("TOKEN_EXPIRE_MINUTES", None)
spec = importlib.util.spec_from_file_location("mfa_helpers", ROOT / "reference" / "mfa_helpers.py")
mfa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mfa)

T0 = datetime(2026, 1, 1, 12, 0, 0)       # naive UTC, as the reference stores it
EPOCH = datetime(1970, 1, 1)


def ts(dt):
    return int((dt - EPOCH).total_seconds())


def user(**kw):
    return SimpleNamespace(**{"failed_attempts": 0, "locked_until": None, **kw})


class Lockout(unittest.TestCase):
    def test_five_failures_lock_for_15_minutes(self):
        u = user()
        results = [mfa.register_failure(u, T0) for _ in range(5)]
        self.assertEqual(results, [False, False, False, False, True])
        self.assertEqual(u.locked_until, T0 + timedelta(minutes=15))
        self.assertTrue(mfa.lock_active(u, T0 + timedelta(minutes=14, seconds=59)))

    def test_one_wrong_attempt_after_the_lock_runs_out_does_not_lock_again(self):
        u = user()
        for _ in range(5):
            mfa.register_failure(u, T0)
        later = T0 + timedelta(minutes=16)
        self.assertFalse(mfa.lock_active(u, later))
        self.assertFalse(mfa.register_failure(u, later))      # 401, not 423
        self.assertEqual(u.failed_attempts, 1)
        self.assertIsNone(u.locked_until)

    def test_clear_expired_lock_leaves_a_live_lock_alone(self):
        u = user(failed_attempts=5, locked_until=T0 + timedelta(minutes=5))
        mfa.clear_expired_lock(u, T0)
        self.assertEqual(u.failed_attempts, 5)
        self.assertTrue(mfa.lock_active(u, T0))

    def test_locked_message_says_the_minutes_left(self):
        u = user(failed_attempts=5, locked_until=T0 + timedelta(minutes=14, seconds=1))
        self.assertIn("15 minutes", mfa.locked_message(u, T0))
        u.locked_until = T0 + timedelta(seconds=30)
        self.assertIn("1 minute.", mfa.locked_message(u, T0))
        self.assertEqual(mfa.lock_minutes_left(user(), T0), 0)


class Sessions(unittest.TestCase):
    def setUp(self):
        self.now = ts(T0)
        self.claims = mfa.session_claims("a@example.com", "Viewer", True, now=self.now)

    def test_claims_match_the_standards(self):
        c = self.claims
        self.assertEqual(set(c), {"sub", "role", "type", "mfa", "iat", "auth_time", "exp"})
        self.assertEqual(c["type"], "access")
        self.assertEqual(c["exp"], self.now + 30 * 60)         # idle time
        self.assertEqual(c["auth_time"], self.now)
        self.assertIsNone(mfa.session_problem(c, now=self.now + 60))

    def test_scope_is_added_only_when_given(self):
        c = mfa.session_claims("a@example.com", "Viewer", False, scope="mfa_enrol", now=self.now)
        self.assertEqual(c["scope"], "mfa_enrol")

    def test_token_without_a_type_is_refused(self):
        c = dict(self.claims)
        del c["type"]
        self.assertIsNotNone(mfa.session_problem(c, now=self.now))
        c["type"] = "mfa_pending"
        self.assertIsNotNone(mfa.session_problem(c, now=self.now))

    def test_token_without_iat_or_auth_time_is_refused(self):
        for key in ("iat", "auth_time"):
            c = dict(self.claims)
            del c[key]
            self.assertIsNotNone(mfa.session_problem(c, now=self.now), key)

    def test_idle_timeout(self):
        self.assertIsNotNone(mfa.session_problem(self.claims, now=self.now + 31 * 60))

    def test_keepalive_extends_but_never_past_the_absolute_limit(self):
        auth = self.now
        t = auth
        for _ in range(40):                                    # a keepalive every 20 minutes for 13 hours
            t += 20 * 60
            c = mfa.session_claims("a@example.com", "Viewer", True, auth_time=auth, now=t)
            self.assertLessEqual(c["exp"], auth + 8 * 3600)
        self.assertEqual(c["exp"], auth + 8 * 3600)
        self.assertIsNotNone(mfa.session_problem(c, now=auth + 8 * 3600))

    def test_password_reset_ends_older_sessions(self):
        changed = T0 + timedelta(minutes=10)
        self.assertEqual(mfa.session_problem(self.claims, changed, now=self.now + 11 * 60),
                         "password changed after this session started")
        newer = mfa.session_claims("a@example.com", "Viewer", True, now=ts(changed) + 5)
        self.assertIsNone(mfa.session_problem(newer, changed, now=ts(changed) + 10))

    def test_60_second_allowance_on_iat(self):
        changed = T0 + timedelta(seconds=30)                   # token issued 30 s before the change was recorded
        self.assertIsNone(mfa.session_problem(self.claims, changed, now=self.now + 60))


class RoutesUseTheHelpers(unittest.TestCase):
    """The routes file is an excerpt, so check that it calls the tested helpers and not the old code."""
    text = (ROOT / "reference" / "routes_fastapi.py").read_text(encoding="utf-8")

    def test_lockout_goes_through_the_helpers(self):
        self.assertEqual(self.text.count("mfa.register_failure(user)"), 3)    # password, second step, passkey removal
        self.assertEqual(self.text.count("mfa.clear_expired_lock(user)"), 2)  # login and pending_user
        self.assertNotIn("failed_attempts = (user.failed_attempts", self.text)

    def test_sessions_go_through_the_helpers(self):
        self.assertIn("mfa.session_problem(payload, user.password_changed_at)", self.text)
        self.assertIn("mfa.session_claims(", self.text)
        self.assertNotIn('not in (None, "access")', self.text)
        self.assertIn('"/api/auth/keepalive"', self.text)
        self.assertIn('"/api/auth/session"', self.text)

    def test_unknown_email_costs_a_password_check(self):
        self.assertIn("verify_password(form.password, DUMMY_PASSWORD_HASH)", self.text)

    def test_removing_a_passkey_needs_the_password_and_emails_the_user(self):
        start = self.text.index("def passkey_remove(")
        body = self.text[start:self.text.index("\n@app.", start)]
        self.assertIn("data: PasswordIn", body)
        self.assertLess(body.index("verify_password(data.password"), body.index("db.delete(k)"))
        self.assertIn("mfa.register_failure(user)", body)
        self.assertIn("send_email(user.email", body)
        self.assertIn('"MFA_REMOVE"', body)

    def test_request_bodies_are_limited(self):
        self.assertIn('method: Literal["passkey", "totp", "email", "backup"]', self.text)
        self.assertIn("max_length=32", self.text)
        self.assertIn("max_length=60", self.text)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=1).result
    sys.exit(0 if result.wasSuccessful() else 1)
