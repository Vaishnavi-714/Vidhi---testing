'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { createServer } = require('../src/server');
const { UserStore } = require('../src/userStore');
const { SessionStore } = require('../src/sessionStore');
const { PasswordResetService } = require('../src/passwordReset');

const account = { firstName: 'Ada', lastName: 'Lovelace', email: 'ada@example.com', password: 'Str0ng!Pass' };
const NEW = 'N3w!Passw0rd';

async function withServer(fn, { mailer } = {}) {
  const clock = { time: 0 };
  const mail = [];
  const users = new UserStore();
  const sessions = new SessionStore();
  const resets = new PasswordResetService({
    users, sessions, baseUrl: 'https://app.test/', now: () => clock.time,
    mailer: mailer || { send: async (m) => { mail.push(m); } },
  });
  await users.create(account);
  const server = createServer(users, sessions, resets);
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (path, body, headers = {}) => {
    const res = await fetch(`${base}${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
    });
    return { status: res.status, headers: res.headers, body: await res.json() };
  };
  const request = (email = account.email) => post('/api/password-reset/request', { email });
  const confirm = (token, password = NEW, confirmPassword = password) =>
    post('/api/password-reset/confirm', { token, password, confirmPassword });
  const lastToken = () => mail.at(-1).text.match(/#token=([0-9a-f]{64})/)[1];
  const login = (password) => post('/api/login', { email: account.email, password });
  try {
    await fn({ base, post, request, confirm, login, lastToken, mail, clock, users });
  } finally { server.close(); }
}

test('full reset changes the password, ends sessions and confirms', () => withServer(async (t) => {
  const cookie = (await t.login(account.password)).headers.get('set-cookie').split(';')[0];
  assert.strictEqual((await t.request(' ADA@Example.com ')).status, 200);
  assert.strictEqual(t.mail[0].to, account.email);
  assert.match(t.mail[0].text, /https:\/\/app\.test\/reset-password#token=/);
  const token = t.lastToken();
  assert.strictEqual((await t.post('/api/password-reset/verify', { token })).status, 200);
  const res = await t.confirm(token);
  assert.strictEqual(res.status, 200);
  assert.match(res.body.message, /has been reset/);
  assert.strictEqual(t.mail.at(-1).subject, 'Your password was changed');
  assert.strictEqual((await t.login(account.password)).status, 401);
  assert.strictEqual((await t.login(NEW)).status, 200);
  assert.strictEqual((await fetch(`${t.base}/api/me`, { headers: { Cookie: cookie } })).status, 401);
}));

test('unknown email gets the same response and no mail; malformed email errors', () => withServer(async (t) => {
  const unknown = await t.request('nobody@example.com');
  assert.strictEqual(t.mail.length, 0);
  const known = await t.request();
  assert.deepStrictEqual([unknown.status, unknown.body], [known.status, known.body]);
  for (const email of ['nope', '', undefined]) {
    const res = await t.post('/api/password-reset/request', { email });
    assert.strictEqual(res.status, 400);
    assert.ok(res.body.errors.email);
  }
}));

test('tokens cannot be reused, even concurrently', () => withServer(async (t) => {
  await t.request();
  const token = t.lastToken();
  const results = await Promise.all([t.confirm(token), t.confirm(token)]);
  assert.deepStrictEqual(results.map((r) => r.status).sort(), [200, 410]);
  const again = await t.confirm(token);
  assert.strictEqual(again.body.reason, 'used');
}));

test('expired, forged and superseded tokens are rejected', () => withServer(async (t) => {
  await t.request();
  const first = t.lastToken();
  t.clock.time = 60_000;
  await t.request();
  const second = t.lastToken();
  assert.strictEqual((await t.confirm(first)).body.reason, 'invalid');
  for (const token of ['forged', undefined, 5]) assert.strictEqual((await t.confirm(token)).status, 400);
  t.clock.time += 15 * 60_000;
  const res = await t.confirm(second);
  assert.strictEqual(res.status, 410);
  assert.match(res.body.message, /expired/);
  assert.strictEqual((await t.login(account.password)).status, 200);
}));

test('password errors are reported and do not consume the token', () => withServer(async (t) => {
  await t.request();
  const token = t.lastToken();
  const weak = await t.confirm(token, 'weak');
  assert.ok(weak.body.errors.password);
  const mismatch = await t.confirm(token, NEW, `${NEW}x`);
  assert.strictEqual(mismatch.body.errors.confirmPassword, 'Passwords do not match.');
  assert.strictEqual((await t.confirm(token)).status, 200);
}));

test('repeat requests within the cooldown send one email', () => withServer(async (t) => {
  await t.request();
  await t.request();
  assert.strictEqual(t.mail.length, 1);
}));

test('a failed delivery does not block retrying', (ctx) => {
  ctx.mock.method(console, 'error', () => {});
  let attempts = 0;
  return withServer(async (t) => {
    assert.strictEqual((await t.request()).status, 200);
    assert.strictEqual((await t.request()).status, 200);
    assert.strictEqual(attempts, 2);
  }, { mailer: { send: async () => { attempts++; throw new Error('down'); } } });
});

test('a failed password update leaves the token usable', () => withServer(async (t) => {
  await t.request();
  const token = t.lastToken();
  const { updatePassword } = t.users;
  t.users.updatePassword = async () => { throw new Error('db down'); };
  assert.strictEqual((await t.confirm(token)).status, 500);
  t.users.updatePassword = updatePassword;
  assert.strictEqual((await t.confirm(token)).status, 200);
}));

test('serves the pages, links from login and rejects non-JSON posts', () => withServer(async (t) => {
  for (const path of ['/forgot-password', '/reset-password']) {
    assert.strictEqual((await fetch(`${t.base}${path}`)).status, 200);
  }
  assert.match(await (await fetch(`${t.base}/login`)).text(), /href="\/forgot-password"/);
  const res = await t.post('/api/password-reset/request', { email: account.email }, { 'Content-Type': 'text/plain' });
  assert.strictEqual(res.status, 415);
  assert.strictEqual((await t.post('/api/password-reset/nope', {})).status, 404);
}));
