'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { createServer } = require('../src/server');
const { SessionStore } = require('../src/sessionStore');

const account = { firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.com', password: 'Str0ng!Pass', confirmPassword: 'Str0ng!Pass' };
const creds = { email: account.email, password: account.password };

async function withServer(fn, sessions) {
  const server = createServer(undefined, sessions);
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, body, headers = {}) => fetch(`${base}${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
  });
  const get = (path, cookie) => fetch(`${base}${path}`, { redirect: 'manual', headers: cookie ? { Cookie: cookie } : {} });
  try {
    assert.strictEqual((await post('/api/register', account)).status, 201);
    await fn({ post, get, base });
  } finally { server.close(); }
}

const cookieOf = (res) => res.headers.get('set-cookie').split(';')[0];

test('valid credentials log in and grant access', () => withServer(async ({ post, get }) => {
  const res = await post('/api/login', { email: ' ADA@Example.com ', password: account.password });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
  assert.strictEqual((await res.json()).user.passwordHash, undefined);
  const cookie = cookieOf(res);
  const me = await get('/api/me', cookie);
  assert.strictEqual(me.status, 200);
  assert.strictEqual((await me.json()).user.email, account.email);
  assert.strictEqual((await get('/dashboard', cookie)).status, 200);
}));

test('wrong password and unknown email give the same error', () => withServer(async ({ post }) => {
  const bad = await post('/api/login', { ...creds, password: 'Wr0ng!Pass' });
  const unknown = await post('/api/login', { ...creds, email: 'nobody@example.com' });
  for (const res of [bad, unknown]) {
    assert.strictEqual(res.status, 401);
    assert.strictEqual(res.headers.get('set-cookie'), null);
    assert.deepStrictEqual(await res.json(), { message: 'Invalid email or password.' });
  }
}));

test('missing or malformed input is reported per field', () => withServer(async ({ post }) => {
  let res = await post('/api/login', {});
  assert.strictEqual(res.status, 400);
  const { errors } = await res.json();
  assert.ok(errors.email && errors.password);
  res = await post('/api/login', { email: 'nope', password: 'x' });
  assert.ok((await res.json()).errors.email);
  assert.strictEqual((await post('/api/login', null)).status, 400);
}));

test('non-JSON login posts are rejected', () => withServer(async ({ post }) => {
  const res = await post('/api/login', creds, { 'Content-Type': 'text/plain' });
  assert.strictEqual(res.status, 415);
}));

test('protected routes reject unauthenticated requests', () => withServer(async ({ get }) => {
  for (const cookie of [undefined, 'sid=forged']) {
    assert.strictEqual((await get('/api/me', cookie)).status, 401);
    const page = await get('/dashboard', cookie);
    assert.strictEqual(page.status, 302);
    assert.strictEqual(page.headers.get('location'), '/login');
  }
}));

test('logout invalidates the session', () => withServer(async ({ post, get }) => {
  const cookie = cookieOf(await post('/api/login', creds));
  const res = await post('/api/logout', {}, { Cookie: cookie });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('set-cookie'), /Max-Age=0/);
  assert.strictEqual((await get('/api/me', cookie)).status, 401);
}));

test('sessions expire', () => {
  let time = 0;
  const sessions = new SessionStore({ ttlMs: 1000, now: () => time });
  return withServer(async ({ post, get }) => {
    const cookie = cookieOf(await post('/api/login', creds));
    assert.strictEqual((await get('/api/me', cookie)).status, 200);
    time = 1000;
    assert.strictEqual((await get('/api/me', cookie)).status, 401);
  }, sessions);
});

test('serves the login page', () => withServer(async ({ get }) => {
  const res = await get('/login');
  assert.strictEqual(res.status, 200);
  assert.match(await res.text(), /autocomplete="current-password"/);
}));
