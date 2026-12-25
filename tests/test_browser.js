// Tests for reference/passkey_browser.js: every request goes through api(), which sends the CSRF header,
// retries once on a CSRF failure and keeps the HTTP status on errors.
//
//     node tests/test_browser.js
//
// Needs only Node.js 18+. The page and the network are stand-ins; nothing is sent anywhere.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const file = path.join(__dirname, '..', 'reference', 'passkey_browser.js');
const source = fs.readFileSync(file, 'utf8');

// Only api() and the CSRF refresh may call fetch() directly.
const direct = source.split('\n').filter(l => /\bfetch\(/.test(l) && !/^\s*\/\//.test(l));
assert.strictEqual(direct.length, 2, 'only api() and refreshCsrf() may call fetch(): ' + direct.join(' | '));

function page(responses) {
  const calls = [];
  const shown = { error: null, login: null, reset: 0, app: 0 };
  const ctx = {
    document: { cookie: 'other=1; myapp_csrftoken=tok%201', getElementById: () => ({ checked: true, disabled: false, value: '' }) },
    fetch: async (url, opts = {}) => {
      calls.push({ url, opts });
      const [status, body] = responses.shift() || [200, {}];
      return { ok: status < 400, status, json: async () => body };
    },
    mfaError: m => { shown.error = m; },
    showLoginError: m => { shown.login = m; },
    resetLoginSteps: () => { shown.reset++; },
    showApp: async () => { shown.app++; },
    showToast: () => {},
    console,
  };
  vm.createContext(ctx);
  vm.runInContext(source + '\nthis.api = api; this.mfaFinish = mfaFinish;', ctx);
  return { ctx, calls, shown };
}

const tests = {
  async 'api sends the CSRF header from the app cookie'() {
    const { ctx, calls } = page([[200, { ok: 1 }]]);
    const data = await ctx.api('/api/x', { method: 'POST', body: '{}' });
    assert.deepStrictEqual(data, { ok: 1 });
    assert.strictEqual(calls[0].opts.headers['X-CSRFToken'], 'tok 1');
  },
  async 'api retries once after a CSRF failure, then gives up'() {
    const { ctx, calls } = page([[403, { detail: 'CSRF token missing' }], [200, {}], [403, { detail: 'CSRF token missing' }]]);
    await assert.rejects(ctx.api('/api/x', { method: 'POST' }), e => e.status === 403);
    assert.deepStrictEqual(calls.map(c => c.url), ['/api/x', '/api/auth/csrf', '/api/x']);
  },
  async 'api keeps the status and detail on errors'() {
    const { ctx } = page([[423, { detail: 'Account locked. Try again in 3 minutes.' }]]);
    await assert.rejects(ctx.api('/api/x'), e => e.status === 423 && /3 minutes/.test(e.message));
  },
  async 'mfaFinish posts through api, with the CSRF header'() {
    const { ctx, calls, shown } = page([[200, { user: { id: 1 } }]]);
    await ctx.mfaFinish({ method: 'totp', code: '123456' });
    assert.strictEqual(calls[0].url, '/api/auth/mfa/verify');
    assert.strictEqual(calls[0].opts.headers['X-CSRFToken'], 'tok 1');
    assert.strictEqual(JSON.parse(calls[0].opts.body).remember, true);
    assert.strictEqual(shown.app, 1);
  },
  async 'mfaFinish sends an expired sign-in back to the password step'() {
    const { ctx, shown } = page([[401, { detail: 'Your sign-in has expired. Enter your password again.' }]]);
    await ctx.mfaFinish({ method: 'totp', code: '1' });
    assert.strictEqual(shown.reset, 1);
    assert.match(shown.login, /expired/);
    assert.strictEqual(shown.app, 0);
  },
  async 'mfaFinish shows a wrong code or a lock in the second-step screen'() {
    const { ctx, shown } = page([[423, { detail: 'Account locked. Try again in 15 minutes.' }]]);
    await ctx.mfaFinish({ method: 'totp', code: '1' });
    assert.match(shown.error, /15 minutes/);
    assert.strictEqual(shown.reset, 0);
  },
};

(async () => {
  let failed = 0;
  for (const [name, fn] of Object.entries(tests)) {
    try { await fn(); console.log('ok   ' + name); }
    catch (e) { failed++; console.log('FAIL ' + name + ': ' + e.message); }
  }
  console.log(`${Object.keys(tests).length} browser tests, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
