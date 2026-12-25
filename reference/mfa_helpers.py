"""Reference: MFA helper module (taken from a working FastAPI app, names made generic).

Stack: Python 3.11+, py_webauthn 2.2.0, pyotp 2.9.0, segno 1.6.1, cryptography (Fernet).
    pip install webauthn==2.2.0 pyotp==2.9.0 segno==1.6.1 cryptography

Secrets at rest:
  - TOTP secrets are encrypted with a key derived from SECRET_KEY (Fernet). Rotating SECRET_KEY means
    users must set up the authenticator app again.
  - Email codes, backup codes and remember-device tokens are stored only as keyed (HMAC) hashes.
  - Passkeys store only the PUBLIC key. Nothing secret about a passkey ever reaches the server.

Change APP_NAME / RP_NAME / the purpose strings ("myapp-mfa-...") per app. Keep the purpose strings stable
once in production: changing them invalidates stored hashes and encrypted secrets.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import time
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlparse

APP_NAME = "My App"                     # shown in authenticator apps and the passkey prompt
RP_NAME = "My App"                      # WebAuthn relying party display name
METHODS = ("passkey", "totp", "email")  # order = preference order shown at sign-in (passkey first)
METHOD_LABELS = {"passkey": "Passkey", "totp": "Authenticator app", "email": "Email code", "backup": "Backup code"}
EMAIL_CODE_MINUTES = 10
EMAIL_CODE_ATTEMPTS = 5
CHALLENGE_MINUTES = 5                   # passkey challenges live 5 minutes and are single-use
BACKUP_CODE_COUNT = 10
PENDING_MINUTES = 5                     # time between "password OK" and "second step done"


def _key(secret_key: str, purpose: str) -> bytes:
    return hashlib.sha256(f"{purpose}:{secret_key}".encode()).digest()


# ── encryption of TOTP secrets ──────────────────────────────────────────────
def _fernet(secret_key: str):
    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(_key(secret_key, "myapp-mfa-totp")))


def encrypt(secret_key: str, value: str) -> str:
    return _fernet(secret_key).encrypt(value.encode()).decode()


def decrypt(secret_key: str, token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    try:
        return _fernet(secret_key).decrypt(token.encode()).decode()
    except Exception:
        return None


def keyed_hash(secret_key: str, value: str) -> str:
    return hmac.new(_key(secret_key, "myapp-mfa-hash"), value.encode(), hashlib.sha256).hexdigest()


# ── TOTP (authenticator app) ────────────────────────────────────────────────
def new_totp_secret() -> str:
    import pyotp
    return pyotp.random_base32()


def totp_uri(secret: str, email: str, issuer: str = APP_NAME) -> str:
    import pyotp
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def totp_match_step(secret: str, code: str, last_step: Optional[int], now: Optional[float] = None) -> Optional[int]:
    """Return the matched 30-second step (one step of clock drift either way) if the code is valid and newer
    than the last one used, so a code cannot be replayed. Store the returned step on the user."""
    import pyotp
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    now = now or time.time()
    totp = pyotp.TOTP(secret)
    base = int(now // 30)
    for step in (base - 1, base, base + 1):
        if hmac.compare_digest(totp.at(step * 30), code):
            if last_step is not None and step <= last_step:
                return None
            return step
    return None


def qr_svg_data_uri(text: str) -> str:
    """QR code generated on the server (no third-party QR service sees the secret)."""
    import segno
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="svg", scale=5, border=2, dark="#0a1f44")
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


# ── codes ───────────────────────────────────────────────────────────────────
def new_email_code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


def new_backup_codes() -> list:
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"   # no 0/o/1/l/i look-alikes
    return ["".join(secrets.choice(alphabet) for _ in range(5)) + "-" + "".join(secrets.choice(alphabet) for _ in range(5))
            for _ in range(BACKUP_CODE_COUNT)]


def normalise_backup(code: str) -> str:
    c = (code or "").strip().lower().replace(" ", "").replace("-", "")
    return c[:5] + "-" + c[5:] if len(c) == 10 else c


# ── passkeys (WebAuthn) ─────────────────────────────────────────────────────
def rp_config(portal_url: str):
    """Relying party ID and origin come from PORTAL_URL (override with WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN).
    Passkeys only work when the app is opened on this exact address (localhost is allowed over http).
    IP addresses never work: browsers refuse WebAuthn on them (SecurityError)."""
    u = urlparse(portal_url)
    origin = os.getenv("WEBAUTHN_ORIGIN", f"{u.scheme}://{u.netloc}").rstrip("/")
    rp_id = os.getenv("WEBAUTHN_RP_ID", u.hostname or "localhost")
    return rp_id, origin


def registration_options(rp_id: str, user_id: str, email: str, display: str, existing_ids: list):
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers import base64url_to_bytes
    from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                          ResidentKeyRequirement, UserVerificationRequirement)
    opts = generate_registration_options(
        rp_id=rp_id, rp_name=RP_NAME, user_id=user_id.encode(), user_name=email,
        user_display_name=display or email,
        # stops the same authenticator being registered twice (browser raises InvalidStateError)
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i in existing_ids],
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED,
                                                               user_verification=UserVerificationRequirement.PREFERRED),
        timeout=120000)
    return json.loads(options_to_json(opts)), opts.challenge


def verify_registration(credential: dict, challenge: bytes, rp_id: str, origin: str):
    from webauthn import verify_registration_response
    from webauthn.helpers import bytes_to_base64url
    v = verify_registration_response(credential=credential, expected_challenge=challenge, expected_origin=origin,
                                     expected_rp_id=rp_id, require_user_verification=False)
    return {"credential_id": bytes_to_base64url(v.credential_id),
            "public_key": bytes_to_base64url(v.credential_public_key), "sign_count": v.sign_count}


def authentication_options(rp_id: str, credential_ids: list):
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers import base64url_to_bytes
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
    opts = generate_authentication_options(
        rp_id=rp_id, allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(i)) for i in credential_ids],
        user_verification=UserVerificationRequirement.PREFERRED, timeout=120000)
    return json.loads(options_to_json(opts)), opts.challenge


def verify_authentication(credential: dict, challenge: bytes, rp_id: str, origin: str, public_key_b64: str,
                          sign_count: int) -> int:
    """Raises on any failure (wrong challenge, wrong origin/rp_id, bad signature, sign-count went backwards).
    Returns the new sign count, which the caller must save."""
    from webauthn import verify_authentication_response
    from webauthn.helpers import base64url_to_bytes
    v = verify_authentication_response(credential=credential, expected_challenge=challenge, expected_rp_id=rp_id,
                                       expected_origin=origin, credential_public_key=base64url_to_bytes(public_key_b64),
                                       credential_current_sign_count=sign_count or 0, require_user_verification=False)
    return v.new_sign_count


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def from_b64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def expires_in(minutes: int) -> datetime:
    return datetime.utcnow() + timedelta(minutes=minutes)
