'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { createServer } = require('../src/server');

const valid = { firstName: 'Ada', lastName: 'Lovelace', email: 'Ada@Example.com', password: 'Str0ng!Pass', confirmPassword: 'Str0ng!Pass' };

async function withServer(fn) {
  const server = createServer();
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (body) => fetch(`${base}/api/register`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  try { await fn(post, base); } finally { server.close(); }
}

test('registers a valid user', () => withServer(async (post) => {
  const res = await post(valid);
  assert.strictEqual(res.status, 201);
  const data = await res.json();
  assert.match(data.message, /successful/i);
  assert.strictEqual(data.user.email, 'ada@example.com');
  assert.strictEqual(data.user.passwordHash, undefined);
}));

test('mandatory fields are validated', () => withServer(async (post) => {
  const res = await post({});
  assert.strictEqual(res.status, 400);
  const { errors } = await res.json();
  for (const f of ['firstName', 'lastName', 'email', 'password', 'confirmPassword']) assert.ok(errors[f], f);
}));

test('invalid email rejected', () => withServer(async (post) => {
  const res = await post({ ...valid, email: 'nope' });
  assert.strictEqual(res.status, 400);
  assert.ok((await res.json()).errors.email);
}));

test('weak password and mismatch rejected', () => withServer(async (post) => {
  let res = await post({ ...valid, password: 'weak', confirmPassword: 'weak' });
  assert.strictEqual(res.status, 400);
  assert.ok((await res.json()).errors.password);
  res = await post({ ...valid, confirmPassword: 'Different1!' });
  assert.strictEqual(res.status, 400);
  assert.ok((await res.json()).errors.confirmPassword);
}));

test('duplicate email prevented (case-insensitive)', () => withServer(async (post) => {
  assert.strictEqual((await post(valid)).status, 201);
  const res = await post({ ...valid, email: 'ADA@example.com' });
  assert.strictEqual(res.status, 409);
  assert.ok((await res.json()).errors.email);
}));

test('serves the registration page', () => withServer(async (_p, base) => {
  const res = await fetch(`${base}/register`);
  assert.strictEqual(res.status, 200);
  assert.match(await res.text(), /Create an account/);
}));
