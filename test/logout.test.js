'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { createServer } = require('../src/server');
const { SessionStore } = require('../src/sessionStore');

const account = { firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.com', password: 'Str0ng!Pass', confirmPassword: 'Str0ng!Pass' };

async function withServer(fn) {
  const sessions = new SessionStore();
  const server = createServer(undefined, sessions);
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const request = (method, path, { cookie, body } = {}) => fetch(`${base}${path}`, {
    method,
    redirect: 'manual',
    headers: { ...(cookie && { Cookie: cookie }), ...(body && { 'Content-Type': 'application/json' }) },
    body: body && JSON.stringify(body),
  });
  const login = async () => {
    const res = await request('POST', '/api/login', { body: { email: account.email, password: account.password } });
    assert.strictEqual(res.status, 200);
    return res.headers.get('set-cookie').split(';')[0];
  };
  try {
    assert.strictEqual((await request('POST', '/api/register', { body: account })).status, 201);
    await fn({ request, login, sessions });
  } finally { server.close(); }
}

async function assertNoAccess(request, cookie) {
  const page = await request('GET', '/dashboard', { cookie });
  assert.strictEqual(page.status, 302);
  assert.strictEqual(page.headers.get('location'), '/login');
  assert.strictEqual((await request('GET', '/api/me', { cookie })).status, 401);
}

test('TC-01: an authenticated user can log out', () => withServer(async ({ request, login }) => {
  const cookie = await login();
  assert.strictEqual((await request('GET', '/dashboard', { cookie })).status, 200);
  const res = await request('POST', '/api/logout', { cookie });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('set-cookie'), /^sid=; HttpOnly; SameSite=Strict; Path=\/; Max-Age=0/);
  await assertNoAccess(request, 'sid=');
}));

test('TC-02: the token is invalidated on the server and cannot be replayed', () => withServer(async ({ request, login, sessions }) => {
  const cookie = await login();
  const token = cookie.slice('sid='.length);
  assert.ok(sessions.get(token));
  await request('POST', '/api/logout', { cookie });
  assert.strictEqual(sessions.get(token), undefined);
  await assertNoAccess(request, cookie);
}));

test('logout ends only the current session', () => withServer(async ({ request, login }) => {
  const first = await login();
  const second = await login();
  await request('POST', '/api/logout', { cookie: first });
  await assertNoAccess(request, first);
  assert.strictEqual((await request('GET', '/api/me', { cookie: second })).status, 200);
}));

test('logout without a session cookie succeeds and sets no cookie', () => withServer(async ({ request }) => {
  const res = await request('POST', '/api/logout');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.headers.get('set-cookie'), null);
}));

test('logging out twice or with an unknown token is harmless', () => withServer(async ({ request, login }) => {
  const cookie = await login();
  for (const c of [cookie, cookie, 'sid=forged']) {
    assert.strictEqual((await request('POST', '/api/logout', { cookie: c })).status, 200);
  }
}));

test('a GET request does not log the user out', () => withServer(async ({ request, login }) => {
  const cookie = await login();
  assert.strictEqual((await request('GET', '/api/logout', { cookie })).status, 404);
  assert.strictEqual((await request('GET', '/api/me', { cookie })).status, 200);
}));
