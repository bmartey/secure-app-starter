// Reference: browser side of passkeys (taken from a working app's front end).
// Plain JS, no library. Works with py_webauthn's options_to_json() output and accepts back exactly the
// JSON shape py_webauthn's verify_*_response() expects. Other server libraries (SimpleWebAuthn,
// webauthn4j, lbuchs/WebAuthn ...) use the same base64url JSON, but check their docs.
//
// `api(path, opts)` is the app's ONE fetch wrapper. EVERY call goes through it, sign-in steps included,
// so the CSRF header is always sent. A minimal version is below; keep your app's own if it does the same.

// ── the fetch wrapper (standards section 13, template section 3) ──
const CSRF_COOKIE = 'myapp_csrftoken';            // the app's own cookie name, so apps on one host don't clash
function csrfToken() {
  const m = document.cookie.match(new RegExp('(?:^|; )' + CSRF_COOKIE + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : '';
}
async function refreshCsrf() { await fetch('/api/auth/csrf', { credentials: 'same-origin' }); }   // sets a new cookie
async function api(path, opts = {}, retried = false) {
  const headers = { 'Content-Type': 'application/json', 'X-CSRFToken': csrfToken(), ...(opts.headers || {}) };
  const res = await fetch(path, { credentials: 'same-origin', ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403 && /csrf/i.test(data.detail || '') && !retried) {    // stale token: refresh, try once more
    await refreshCsrf();
    return api(path, opts, true);
  }
  if (!res.ok) {
    const err = new Error(typeof data.detail === 'string' ? data.detail : 'Request failed');
    err.status = res.status;                     // callers can tell 401 / 423 / 409 apart
    throw err;
  }
  return data;
}

// ── base64url <-> ArrayBuffer ──
function b64uToBuf(s) {
  s = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer;
}
function bufToB64u(b) {
  let s = ''; new Uint8Array(b).forEach(x => { s += String.fromCharCode(x); });
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function passkeysSupported() { return !!(window.PublicKeyCredential && navigator.credentials); }

// ── registration: server options -> navigator.credentials.create -> JSON for the server ──
async function createPasskeyCredential(opts) {
  const publicKey = { ...opts, challenge: b64uToBuf(opts.challenge), user: { ...opts.user, id: b64uToBuf(opts.user.id) },
    excludeCredentials: (opts.excludeCredentials || []).map(c => ({ ...c, id: b64uToBuf(c.id) })) };
  const cred = await navigator.credentials.create({ publicKey });
  return { id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment || null,
    response: { clientDataJSON: bufToB64u(cred.response.clientDataJSON), attestationObject: bufToB64u(cred.response.attestationObject),
      transports: cred.response.getTransports ? cred.response.getTransports() : [] },
    clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {} };
}

// ── sign-in: server options -> navigator.credentials.get -> JSON for the server ──
async function getPasskeyAssertion(opts) {
  const publicKey = { ...opts, challenge: b64uToBuf(opts.challenge),
    allowCredentials: (opts.allowCredentials || []).map(c => ({ ...c, id: b64uToBuf(c.id) })) };
  const a = await navigator.credentials.get({ publicKey });
  return { id: a.id, rawId: bufToB64u(a.rawId), type: a.type, authenticatorAttachment: a.authenticatorAttachment || null,
    response: { clientDataJSON: bufToB64u(a.response.clientDataJSON), authenticatorData: bufToB64u(a.response.authenticatorData),
      signature: bufToB64u(a.response.signature), userHandle: a.response.userHandle ? bufToB64u(a.response.userHandle) : null },
    clientExtensionResults: a.getClientExtensionResults ? a.getClientExtensionResults() : {} };
}

// ── friendly errors (DOMException names from the browser) ──
function passkeyErrorText(e) {
  if (e && e.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out.';
  if (e && e.name === 'SecurityError') return 'Passkeys only work when the app is opened on its usual address (not an IP address).';
  if (e && e.name === 'InvalidStateError') return 'This device already has a passkey for your account.';
  return (e && e.message) || 'The passkey could not be used.';
}

// ── sign-in flow ──
// 1. POST /api/auth/token (form: username, password)
//    -> { mfa_required: true, methods: ['passkey','totp','backup'], remember_days }  (+ httponly mfa_pending cookie)
//    -> or { user, ... } when no second step is needed
// 2. Show the second-step screen: one tab per method. Hide 'passkey' if !passkeysSupported().
//    Show "Remember this device for N days" only when remember_days > 0.
async function mfaUsePasskey() {
  const btn = document.getElementById('btn-mfa-passkey'); btn.disabled = true;
  try {
    const opts = await api('/api/auth/mfa/passkey/options', { method: 'POST' });
    const credential = await getPasskeyAssertion(opts);
    await mfaFinish({ method: 'passkey', credential });
  } catch (e) { mfaError(passkeyErrorText(e)); }
  finally { btn.disabled = false; }
}

async function mfaFinish(payload) {
  let data;
  try {
    data = await api('/api/auth/mfa/verify', { method: 'POST',
      body: JSON.stringify({ ...payload, remember: document.getElementById('mfa-remember').checked }) });
  } catch (e) {
    // 5-minute pending window ran out: back to the password step
    if (e.status === 401 && /expired/i.test(e.message)) { resetLoginSteps(); showLoginError(e.message); return; }
    mfaError(e.message || 'Verification failed'); return;   // 401 wrong, 423 locked (says the minutes left)
  }
  CURRENT_USER = { ...data.user, mfa_enrol_required: false, mfa_setup_due: null };
  resetLoginSteps();
  await showApp();
  if (data.backup_codes_left !== undefined)
    showToast(`Backup code used. ${data.backup_codes_left} left — generate new ones if you are running low.`);
}

// ── add a passkey (My Security page; modal asks for an optional name like "Work laptop") ──
async function createPasskey() {
  const btn = document.getElementById('btn-passkey-create'); btn.disabled = true;
  try {
    const opts = await api('/api/mfa/passkey/register/options', { method: 'POST' });
    const credential = await createPasskeyCredential(opts);
    const r = await api('/api/mfa/passkey/register/verify', { method: 'POST',
      body: JSON.stringify({ credential, name: document.getElementById('passkey-name').value.trim() }) });
    closeModal('modal-passkey');
    await afterEnrol(r);   // if r.backup_codes: show them ONCE (download / copy), then refresh status
  } catch (e) { showToast(e instanceof DOMException ? passkeyErrorText(e) : e.message, 'error'); }
  finally { btn.disabled = false; }
}

// ── after login, if the response says so ──
// data.mfa_enrol_required === true -> only open the My Security page; every other API call returns 401
// data.mfa_setup_due (ISO date)    -> show a banner "Set up two-step verification by <date>"
