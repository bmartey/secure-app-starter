"""Reference: MFA data model + routes (excerpts from a working FastAPI app's models and routes,
lightly trimmed, names made generic). FastAPI + SQLAlchemy + python-jose JWT in httponly cookies + slowapi.

This is NOT a drop-in file: it shows the shape. It assumes the usual imports (json, secrets, typing.Literal,
pydantic Field and field_validator, FastAPI, SQLAlchemy, jose.jwt) and `import mfa_helpers as mfa`. Adapt imports, User model, log_audit(), send_email(),
SECRET_KEY / ALGORITHM / ENVIRONMENT / PORTAL_URL to the target app.

Assumed User columns (add them if the app lacks them):
    failed_attempts INT, locked_until DATETIME, active BOOL, role STR, password_changed_at DATETIME,
    totp_secret_enc TEXT, totp_pending_enc TEXT, totp_last_step INT, email_mfa BOOL,
    mfa_grace_until DATETIME   # set when MFA first becomes required for the user
"""

# ════════════════════════════════════════════════════════════════════════════
# 1. DATA MODEL (SQLAlchemy)
# ════════════════════════════════════════════════════════════════════════════
class SecuritySettings(Base):
    """App-wide MFA policy (one row, id 1). Managed by the Super Admin."""
    __tablename__ = "security_settings"
    id               = Column(Integer, primary_key=True, default=1)
    mfa_enforced     = Column(Boolean, default=False, nullable=False)
    mfa_roles        = Column(JSON, nullable=False, default=list)   # roles MFA is required for
    passkey_enabled  = Column(Boolean, default=False, nullable=False)
    totp_enabled     = Column(Boolean, default=False, nullable=False)
    email_enabled    = Column(Boolean, default=False, nullable=False)
    grace_days       = Column(Integer, default=7, nullable=False)    # days to set up MFA once required
    remember_days    = Column(Integer, default=0, nullable=False)    # 0 = ask every sign-in
    updated_at       = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by       = Column(String, nullable=True)


class MfaPasskey(Base):
    """A registered passkey (WebAuthn credential). Only the public key is stored."""
    __tablename__ = "mfa_passkeys"
    id            = Column(String, primary_key=True, default=_uid("pk"))
    user_id       = Column(String, nullable=False, index=True)
    credential_id = Column(String, nullable=False, unique=True)      # base64url
    public_key    = Column(Text, nullable=False)                     # base64url COSE key
    sign_count    = Column(Integer, default=0, nullable=False)
    transports    = Column(JSON, nullable=False, default=list)
    name          = Column(String, nullable=False)                   # user label, e.g. "Work laptop"
    created_at    = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_used_at  = Column(DateTime, nullable=True)


class MfaBackupCode(Base):
    __tablename__ = "mfa_backup_codes"
    id         = Column(String, primary_key=True, default=_uid("bkc"))
    user_id    = Column(String, nullable=False, index=True)
    code_hash  = Column(String, nullable=False)                      # keyed_hash(f"{user_id}:{code}")
    used_at    = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class MfaChallenge(Base):
    """Short-lived challenge: passkey registration/sign-in, or an emailed code (stored as a hash)."""
    __tablename__ = "mfa_challenges"
    id         = Column(String, primary_key=True, default=_uid("chl"))
    user_id    = Column(String, nullable=False, index=True)
    purpose    = Column(String, nullable=False)   # passkey_register / passkey_login / email_login / email_enrol
    value      = Column(Text, nullable=False)     # base64url challenge or code hash
    expires_at = Column(DateTime, nullable=False)
    attempts   = Column(Integer, default=0, nullable=False)
    used       = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class MfaTrustedDevice(Base):
    """A browser the user chose to remember (skips the second step until it expires or MFA is reset)."""
    __tablename__ = "mfa_trusted_devices"
    id         = Column(String, primary_key=True, default=_uid("dev"))
    user_id    = Column(String, nullable=False, index=True)
    token_hash = Column(String, nullable=False, unique=True)
    user_agent = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=False)


# ════════════════════════════════════════════════════════════════════════════
# 2. CONFIG
# ════════════════════════════════════════════════════════════════════════════
PORTAL_URL = os.getenv("PORTAL_URL", "http://localhost:8088")      # the ONE address users open
MFA_EMERGENCY_DISABLE = os.getenv("MFA_EMERGENCY_DISABLE", "").strip().lower() in ("1", "true", "yes")
# Checked when the e-mail is unknown, so that answer takes as long as a wrong password (no account probing).
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))      # computed once at start-up
# optional: WEBAUTHN_RP_ID / WEBAUTHN_ORIGIN (see mfa_helpers.rp_config)


# ════════════════════════════════════════════════════════════════════════════
# 3. SESSION GATING (who may call what)
# ════════════════════════════════════════════════════════════════════════════
def _session(access_token, db):
    exc = HTTPException(401, "Invalid or expired token")
    if not access_token:
        raise exc
    try:
        payload = jwt.decode(access_token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise exc
    if mfa.session_problem(payload) is not None:             # type=access only, iat/auth_time, idle, absolute
        raise exc
    user = get_user_by_email(payload["sub"], db)
    if not user or not user.active:
        raise exc
    if mfa.session_problem(payload, user.password_changed_at) is not None:   # a password reset ends older sessions
        raise exc
    return user, payload


def get_current_user(access_token: Optional[str] = Cookie(default=None), db: Session = Depends(get_db)):
    """Every normal route uses this."""
    user, payload = _session(access_token, db)
    if payload.get("scope") == "mfa_enrol":
        raise HTTPException(401, "Set up two-step verification to continue")
    if not payload.get("mfa") and mfa_session_needs_mfa(db, user):
        raise HTTPException(401, "Two-step verification is now required. Please sign in again.")
    return user


def get_enrolling_user(access_token: Optional[str] = Cookie(default=None), db: Session = Depends(get_db)):
    """Only the MFA set-up routes (and logout) use this: accepts the limited 'mfa_enrol' session too."""
    return _session(access_token, db)[0]


# ════════════════════════════════════════════════════════════════════════════
# 4. PASSWORD STEP  (POST /api/auth/token)
# ════════════════════════════════════════════════════════════════════════════
@app.post("/api/auth/token")
@limiter.limit("10/minute")
def login(request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = get_user_by_email(form.username, db)
    if not user:
        verify_password(form.password, DUMMY_PASSWORD_HASH)                # same time as a wrong password
        raise HTTPException(401, "Incorrect email or password")          # never reveal whether the account exists
    mfa.clear_expired_lock(user)                                           # a lock that ran out starts the count again
    if mfa.lock_active(user):
        raise HTTPException(423, mfa.locked_message(user))                 # check lockout BEFORE the password
    if not verify_password(form.password, user.hashed_password):
        locked = mfa.register_failure(user)
        db.commit()
        if locked:
            log_audit(user.id, "ACCOUNT_LOCKED", f"{user.email} locked after {mfa.MAX_FAILED_ATTEMPTS} failed attempts", db, request)
            raise HTTPException(423, mfa.locked_message(user))
        raise HTTPException(401, "Incorrect email or password")
    if not user.active:
        raise HTTPException(403, "Account is deactivated")

    # Password is right. Lockout counters are reset only once any second step has passed too.
    s = get_security_settings(db)
    methods = enrolled_methods(db, user, s)
    if methods and not MFA_EMERGENCY_DISABLE:
        if trusted_device_valid(request, user, db):
            return finish_login(user, db, request, mfa_ok=True, how="remembered device")
        response = JSONResponse(content={
            "mfa_required": True, "methods": methods + (["backup"] if has_backup_codes(db, user) else []),
            "remember_days": s.remember_days})
        pending = jwt.encode({"sub": user.email, "type": "mfa_pending",
                              "exp": datetime.utcnow() + timedelta(minutes=mfa.PENDING_MINUTES)}, SECRET_KEY, algorithm=ALGORITHM)
        response.set_cookie("mfa_pending", pending, httponly=True, secure=ENVIRONMENT != "development",
                            samesite="strict", max_age=mfa.PENDING_MINUTES * 60, path="/api/auth")
        log_audit(user.id, "LOGIN_PASSWORD_OK", f"{user.username}: password accepted, second step requested", db, request)
        return response
    if mfa_applies(s, user):                                   # required but nothing set up yet
        now = datetime.utcnow()
        if not user.mfa_grace_until:
            user.mfa_grace_until = now + timedelta(days=max(0, s.grace_days))
            db.commit()
        if now >= user.mfa_grace_until:                        # grace over: only the set-up screens work
            return finish_login(user, db, request, mfa_ok=False, scope="mfa_enrol", how="must set up MFA")
        return finish_login(user, db, request, mfa_ok=False, how="MFA setup due",
                            extra={"mfa_setup_due": user.mfa_grace_until.isoformat()})
    return finish_login(user, db, request, mfa_ok=False)


def set_session_cookie(response, user, mfa_ok: bool, scope: Optional[str] = None, claims: Optional[dict] = None):
    """New sign-in: claims=None. Keepalive passes claims that keep the old auth_time, so the absolute limit holds."""
    claims = claims or mfa.session_claims(user.email, user.role, mfa_ok, scope)
    response.set_cookie("access_token", jwt.encode(claims, SECRET_KEY, algorithm=ALGORITHM), httponly=True,
                        secure=(ENVIRONMENT != "development"), samesite="strict",
                        max_age=claims["exp"] - claims["iat"], path="/")
    return claims


# GET /api/auth/session reports the expiry WITHOUT extending it, so other tabs' activity counts.
@app.get("/api/auth/session")
def session_info(access_token: Optional[str] = Cookie(default=None), db: Session = Depends(get_db)):
    user, payload = _session(access_token, db)
    return {"expires_at": payload["exp"], "idle_minutes": mfa.SESSION_IDLE_MINUTES}


# POST /api/auth/keepalive extends the session (the browser sends it at most every 2 minutes while active).
@app.post("/api/auth/keepalive")
@limiter.limit("60/minute")
def keepalive(request: Request, access_token: Optional[str] = Cookie(default=None), db: Session = Depends(get_db)):
    user, payload = _session(access_token, db)
    claims = mfa.session_claims(user.email, user.role, payload.get("mfa"), payload.get("scope"), payload["auth_time"])
    response = JSONResponse(content={"expires_at": claims["exp"]})
    set_session_cookie(response, user, payload.get("mfa"), payload.get("scope"), claims)
    return response
# An idle sign-out (the browser's countdown ran out, or a 401 "idle timeout") is audited:
#   log_audit(user.id, "LOGOUT_IDLE", f"{user.username}: no activity for {mfa.SESSION_IDLE_MINUTES} minutes", ...)


def finish_login(user, db, request, mfa_ok: bool, scope=None, how="", extra=None):
    user.failed_attempts = 0
    user.locked_until = None
    db.commit()
    log_audit(user.id, "LOGIN", f"{user.username} logged in{' (' + how + ')' if how else ''}", db, request)
    content = {"user": user_profile(user)}
    if scope == "mfa_enrol":
        content["mfa_enrol_required"] = True
    content.update(extra or {})
    response = JSONResponse(content=content)
    set_session_cookie(response, user, mfa_ok, scope)
    response.delete_cookie("mfa_pending", path="/api/auth")
    return response


# ════════════════════════════════════════════════════════════════════════════
# 5. POLICY HELPERS
# ════════════════════════════════════════════════════════════════════════════
def get_security_settings(db) -> SecuritySettings:
    s = db.query(SecuritySettings).filter(SecuritySettings.id == 1).first()
    if not s:
        s = SecuritySettings(id=1, mfa_enforced=False, mfa_roles=list(ROLES), passkey_enabled=False,
                             totp_enabled=False, email_enabled=False, grace_days=7, remember_days=0)
        db.add(s)
        try:
            db.commit()
        except IntegrityError:          # two requests created it at once
            db.rollback()
            s = db.query(SecuritySettings).filter(SecuritySettings.id == 1).first()
    return s


def enabled_methods(s) -> list:
    return [m for m in mfa.METHODS if getattr(s, f"{m}_enabled")]


def user_has_method(db, user, method) -> bool:
    if method == "passkey":
        return db.query(MfaPasskey).filter(MfaPasskey.user_id == user.id).count() > 0
    if method == "totp":
        return bool(user.totp_secret_enc)
    if method == "email":
        return bool(user.email_mfa)
    return False


def enrolled_methods(db, user, s) -> list:
    """Methods the user has set up that the Super Admin has switched on (passkey first)."""
    return [m for m in enabled_methods(s) if user_has_method(db, user, m)]


def has_backup_codes(db, user) -> bool:
    return db.query(MfaBackupCode).filter(MfaBackupCode.user_id == user.id, MfaBackupCode.used_at.is_(None)).count() > 0


def mfa_applies(s, user) -> bool:
    return bool(not MFA_EMERGENCY_DISABLE and s.mfa_enforced and user.role in (s.mfa_roles or []) and enabled_methods(s))


def mfa_session_needs_mfa(db, user) -> bool:
    """A session without a second step stays valid only while MFA is optional for the user, or during the
    set-up grace period when nothing is set up yet."""
    s = get_security_settings(db)
    if not mfa_applies(s, user):
        return False
    if enrolled_methods(db, user, s):
        return True
    return bool(user.mfa_grace_until and datetime.utcnow() >= user.mfa_grace_until)


def trusted_device_valid(request, user, db) -> bool:
    token = request.cookies.get("mfa_trust")
    s = get_security_settings(db)
    if not token or s.remember_days <= 0:
        return False
    dev = db.query(MfaTrustedDevice).filter(MfaTrustedDevice.token_hash == mfa.keyed_hash(SECRET_KEY, token),
                                            MfaTrustedDevice.user_id == user.id).first()
    if not dev or dev.expires_at <= datetime.utcnow():
        return False
    # a password change also forgets remembered devices
    return not (user.password_changed_at and dev.created_at < user.password_changed_at)


def pending_user(request, db):
    """The user in the middle of signing in (password OK, second step not done yet)."""
    token = request.cookies.get("mfa_pending")
    exc = HTTPException(401, "Your sign-in has expired. Enter your password again.")
    if not token:
        raise exc
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise exc
    if payload.get("type") != "mfa_pending":
        raise exc
    user = get_user_by_email(payload.get("sub", ""), db)
    if not user or not user.active:
        raise exc
    mfa.clear_expired_lock(user)
    if mfa.lock_active(user):
        raise HTTPException(423, mfa.locked_message(user))
    return user


def mfa_failed(user, db, request, method):
    """Wrong second step counts toward the SAME lockout as a wrong password."""
    locked = mfa.register_failure(user)
    db.commit()
    log_audit(user.id, "MFA_FAILED", f"{user.username}: wrong {mfa.METHOD_LABELS.get(method, method)}"
              f"{f' — account locked for {mfa.LOCK_MINUTES} minutes' if locked else ''}", db, request)
    if locked:
        log_audit(user.id, "ACCOUNT_LOCKED", f"{user.email} locked after {mfa.MAX_FAILED_ATTEMPTS} failed attempts", db, request)
        raise HTTPException(423, mfa.locked_message(user))
    raise HTTPException(401, "That code or passkey was not accepted. Try again.")


def new_challenge(db, user, purpose, value, minutes) -> MfaChallenge:
    """One live challenge per user+purpose: older ones are deleted."""
    db.query(MfaChallenge).filter(MfaChallenge.user_id == user.id, MfaChallenge.purpose == purpose).delete()
    ch = MfaChallenge(user_id=user.id, purpose=purpose, value=value, expires_at=mfa.expires_in(minutes))
    db.add(ch)
    db.commit()
    return ch


def take_challenge(db, user, purpose) -> Optional[MfaChallenge]:
    ch = (db.query(MfaChallenge).filter(MfaChallenge.user_id == user.id, MfaChallenge.purpose == purpose,
                                        MfaChallenge.used == False).order_by(MfaChallenge.created_at.desc()).first())
    if not ch or ch.expires_at < datetime.utcnow():
        return None
    return ch


def check_passkey(db, user, credential: dict) -> bool:
    ch = take_challenge(db, user, "passkey_login")
    if not ch or not isinstance(credential, dict):
        return False
    ch.used = True                      # burn the challenge BEFORE verifying: one try per challenge
    db.commit()
    pk = db.query(MfaPasskey).filter(MfaPasskey.user_id == user.id,
                                     MfaPasskey.credential_id == str(credential.get("id", ""))).first()
    if not pk:
        return False
    rp_id, origin = mfa.rp_config(PORTAL_URL)
    try:
        new_count = mfa.verify_authentication(credential, mfa.from_b64u(ch.value), rp_id, origin, pk.public_key, pk.sign_count)
    except Exception as e:
        logging.info(f"[MFA] passkey check failed for {user.id}: {e}")   # log the reason, never the credential
        return False
    pk.sign_count = new_count
    pk.last_used_at = datetime.utcnow()
    db.commit()
    return True


def check_backup(db, user, code) -> bool:
    h = mfa.keyed_hash(SECRET_KEY, f"{user.id}:{mfa.normalise_backup(code)}")
    row = db.query(MfaBackupCode).filter(MfaBackupCode.user_id == user.id, MfaBackupCode.code_hash == h,
                                         MfaBackupCode.used_at.is_(None)).first()
    if not row:
        return False
    # conditional update so the same code cannot be used twice at the same moment
    done = db.query(MfaBackupCode).filter(MfaBackupCode.id == row.id, MfaBackupCode.used_at.is_(None)).update(
        {MfaBackupCode.used_at: datetime.utcnow()}, synchronize_session=False)
    db.commit()
    return done == 1


def issue_backup_codes(db, user) -> list:
    db.query(MfaBackupCode).filter(MfaBackupCode.user_id == user.id).delete()
    codes = mfa.new_backup_codes()
    for c in codes:
        db.add(MfaBackupCode(user_id=user.id, code_hash=mfa.keyed_hash(SECRET_KEY, f"{user.id}:{c}")))
    db.commit()
    return codes          # shown to the user ONCE, never stored in plain text


# ════════════════════════════════════════════════════════════════════════════
# 6. SECOND STEP AT SIGN-IN
# ════════════════════════════════════════════════════════════════════════════
MAX_CREDENTIAL_JSON = 16_384     # a real WebAuthn response is a few kilobytes


def _credential_size(v):
    if v is not None and len(json.dumps(v)) > MAX_CREDENTIAL_JSON:
        raise ValueError("credential too large")
    return v


class MfaVerifyIn(BaseModel):
    method: Literal["passkey", "totp", "email", "backup"]
    code: Optional[str] = Field(default=None, max_length=32)
    credential: Optional[dict] = None
    remember: bool = False
    _size = field_validator("credential")(_credential_size)


@app.post("/api/auth/mfa/passkey/options")
@limiter.limit("10/minute")
def mfa_passkey_login_options(request: Request, db: Session = Depends(get_db)):
    user = pending_user(request, db)
    s = get_security_settings(db)
    if "passkey" not in enrolled_methods(db, user, s):
        raise HTTPException(409, "Passkeys are not available for this account")
    ids = [k.credential_id for k in db.query(MfaPasskey).filter(MfaPasskey.user_id == user.id).all()]
    rp_id, _ = mfa.rp_config(PORTAL_URL)
    options, challenge = mfa.authentication_options(rp_id, ids)
    new_challenge(db, user, "passkey_login", mfa.b64u(challenge), mfa.CHALLENGE_MINUTES)
    return options


@app.post("/api/auth/mfa/verify")
@limiter.limit("10/minute")
def mfa_verify(request: Request, data: MfaVerifyIn, db: Session = Depends(get_db)):
    user = pending_user(request, db)
    s = get_security_settings(db)
    methods = enrolled_methods(db, user, s)
    allowed = methods + (["backup"] if methods and has_backup_codes(db, user) else [])
    if data.method not in allowed:
        raise HTTPException(409, "That method is not available for this account")
    ok = {"totp": lambda: check_totp(db, user, data.code or ""),
          "email": lambda: check_email_code(db, user, "email_login", data.code or ""),
          "backup": lambda: check_backup(db, user, data.code or ""),
          "passkey": lambda: check_passkey(db, user, data.credential or {})}[data.method]()
    if not ok:
        mfa_failed(user, db, request, data.method)
    extra = {}
    if data.method == "backup":
        extra["backup_codes_left"] = db.query(MfaBackupCode).filter(MfaBackupCode.user_id == user.id,
                                                                    MfaBackupCode.used_at.is_(None)).count()
    response = finish_login(user, db, request, mfa_ok=True, how=mfa.METHOD_LABELS[data.method], extra=extra)
    if data.remember and s.remember_days > 0:
        token = secrets.token_urlsafe(32)
        db.add(MfaTrustedDevice(user_id=user.id, token_hash=mfa.keyed_hash(SECRET_KEY, token),
                                user_agent=(request.headers.get("user-agent") or "")[:200],
                                expires_at=datetime.utcnow() + timedelta(days=s.remember_days)))
        db.commit()
        response.set_cookie("mfa_trust", token, httponly=True, secure=ENVIRONMENT != "development", samesite="strict",
                            max_age=s.remember_days * 86400, path="/api/auth")
    return response


# ════════════════════════════════════════════════════════════════════════════
# 7. ADDING / REMOVING A PASSKEY (My Security page)
# ════════════════════════════════════════════════════════════════════════════
def method_switched_on(db, method):
    if method not in enabled_methods(get_security_settings(db)):
        raise HTTPException(409, f"{mfa.METHOD_LABELS[method]} is switched off by the Super Admin")


def enrolled_response(db, user, request, method, extra=None):
    """After a method is confirmed: first backup codes if none, and a full session (the user just proved the factor)."""
    content = {"message": f"{mfa.METHOD_LABELS[method]} set up", **(extra or {})}
    if not has_backup_codes(db, user):
        content["backup_codes"] = issue_backup_codes(db, user)
    log_audit(user.id, "MFA_ENROL", f"{user.username} set up {mfa.METHOD_LABELS[method]}", db, request)
    content["status"] = mfa_status_dict(db, user)
    response = JSONResponse(content=content)
    set_session_cookie(response, user, mfa_ok=True)        # upgrades an mfa_enrol / no-mfa session
    return response


def ensure_can_remove(db, user, method):
    s = get_security_settings(db)
    remaining = [m for m in enrolled_methods(db, user, s) if m != method]
    if mfa_applies(s, user) and not remaining:
        raise HTTPException(409, "Two-step verification is required for your account. "
                                 "Set up another method before removing this one.")


@app.post("/api/mfa/passkey/register/options")
@limiter.limit("10/minute")
def passkey_register_options(request: Request, user=Depends(get_enrolling_user), db: Session = Depends(get_db)):
    method_switched_on(db, "passkey")
    rp_id, _ = mfa.rp_config(PORTAL_URL)
    ids = [k.credential_id for k in db.query(MfaPasskey).filter(MfaPasskey.user_id == user.id).all()]
    options, challenge = mfa.registration_options(rp_id, user.id, user.email, user.username, ids)
    new_challenge(db, user, "passkey_register", mfa.b64u(challenge), mfa.CHALLENGE_MINUTES)
    return options


class PasskeyIn(BaseModel):
    credential: dict
    name: Optional[str] = Field(default="", max_length=60)
    _size = field_validator("credential")(_credential_size)


@app.post("/api/mfa/passkey/register/verify")
@limiter.limit("10/minute")
def passkey_register_verify(request: Request, data: PasskeyIn, user=Depends(get_enrolling_user), db: Session = Depends(get_db)):
    method_switched_on(db, "passkey")
    ch = take_challenge(db, user, "passkey_register")
    if not ch:
        raise HTTPException(409, "The passkey request expired. Try again.")
    ch.used = True
    db.commit()
    rp_id, origin = mfa.rp_config(PORTAL_URL)
    try:
        v = mfa.verify_registration(data.credential, mfa.from_b64u(ch.value), rp_id, origin)
    except Exception as e:
        logging.info(f"[MFA] passkey registration failed for {user.id}: {e}")
        raise HTTPException(422, "The passkey could not be verified. Make sure you opened the app on its usual address.")
    if db.query(MfaPasskey).filter(MfaPasskey.credential_id == v["credential_id"]).first():
        raise HTTPException(409, "This passkey is already registered")
    transports = (data.credential.get("response") or {}).get("transports") or []
    name = (data.name or "").strip()[:60] or f"Passkey {db.query(MfaPasskey).filter(MfaPasskey.user_id == user.id).count() + 1}"
    db.add(MfaPasskey(user_id=user.id, credential_id=v["credential_id"], public_key=v["public_key"],
                      sign_count=v["sign_count"], transports=[str(x)[:20] for x in transports][:6], name=name))
    db.commit()
    return enrolled_response(db, user, request, "passkey", {"name": name})


class PasswordIn(BaseModel):
    password: str = Field(min_length=1, max_length=200)


@app.post("/api/mfa/passkeys/{key_id}/remove")
@limiter.limit("5/minute")
def passkey_remove(key_id: str, request: Request, data: PasswordIn, user=Depends(get_current_user), db: Session = Depends(get_db)):
    """Users remove their OWN passkeys, after entering their password again. They are e-mailed, so a
    stolen session cannot quietly take away a sign-in method."""
    if not verify_password(data.password, user.hashed_password):
        locked = mfa.register_failure(user)                   # counts toward the same lockout
        db.commit()
        log_audit(user.id, "MFA_REMOVE_DENIED", f"{user.username}: wrong password when removing a passkey", db, request)
        if locked:
            raise HTTPException(423, mfa.locked_message(user))
        raise HTTPException(401, "That password is not right.")
    k = db.query(MfaPasskey).filter(MfaPasskey.id == key_id, MfaPasskey.user_id == user.id).first()  # own keys only
    if not k:
        raise HTTPException(404, "Passkey not found")
    if db.query(MfaPasskey).filter(MfaPasskey.user_id == user.id).count() == 1:
        ensure_can_remove(db, user, "passkey")
    db.delete(k)
    db.commit()
    log_audit(user.id, "MFA_REMOVE", f"{user.username} removed passkey '{k.name}'", db, request)
    send_email(user.email, "A passkey was removed from your account",
               f"The passkey '{k.name}' was removed from your account. If this wasn't you, change your password "
               "and contact your administrator.")
    return mfa_status_dict(db, user)


@app.post("/api/mfa/backup-codes")
@limiter.limit("5/minute")
def backup_codes_regenerate(request: Request, user=Depends(get_current_user), db: Session = Depends(get_db)):
    if not enrolled_methods(db, user, get_security_settings(db)):
        raise HTTPException(409, "Set up a passkey, authenticator app or email codes first")
    codes = issue_backup_codes(db, user)
    log_audit(user.id, "MFA_BACKUP_CODES", f"{user.username} generated new backup codes", db, request)
    return {"backup_codes": codes}


@app.post("/api/mfa/remembered-devices/forget")
def forget_devices(request: Request, user=Depends(get_current_user), db: Session = Depends(get_db)):
    n = db.query(MfaTrustedDevice).filter(MfaTrustedDevice.user_id == user.id).delete()
    db.commit()
    log_audit(user.id, "MFA_FORGET_DEVICES", f"{user.username} forgot {n} remembered device(s)", db, request)
    response = JSONResponse(content=mfa_status_dict(db, user))
    response.delete_cookie("mfa_trust", path="/api/auth")
    return response


# ════════════════════════════════════════════════════════════════════════════
# 8. SUPER ADMIN: policy + reset a user
# ════════════════════════════════════════════════════════════════════════════
# PUT /api/security/settings  (require_superuser)
#   - 422 if mfa_enforced with no method switched on, or with no roles chosen
#   - 422 if the change would switch off every method the admin uses themself (self lock-out guard)
#   - 409 "N user(s) use only the method(s) you are switching off ... Confirm to continue." unless
#     confirm_affected=true is sent (the UI asks, then resends)
#   - turning enforcement OFF clears every user's mfa_grace_until (fresh grace when turned on again)
#   - audit SECURITY_SETTINGS with a "field: before -> after" list
# GET /api/security/mfa-users   per-user methods, required?, grace_until, backup codes left
# POST /api/users/{id}/mfa/reset
def reset_user_mfa(db, target):
    target.totp_secret_enc = target.totp_pending_enc = None
    target.totp_last_step = None
    target.email_mfa = False
    target.mfa_grace_until = None
    for model in (MfaPasskey, MfaBackupCode, MfaChallenge, MfaTrustedDevice):
        db.query(model).filter(model.user_id == target.id).delete()
    db.commit()
#   then audit MFA_RESET and email the user ("your two-step verification was reset; if this wasn't you, ...")
