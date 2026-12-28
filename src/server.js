'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const { validateRegistration, validateLogin } = require('./validation');
const { UserStore, DuplicateEmailError } = require('./userStore');
const { SessionManager } = require('./sessionManager');
const { createProtectedRoutes } = require('./protectedRoutes');

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 100000) { reject(new Error('too large')); req.destroy(); }
    });
    req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

function createServer(store = new UserStore(), sessions) {
  const sessionManager = new SessionManager(sessions);
  const send = (res, status, obj, headers = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
    res.end(JSON.stringify(obj));
  };
  const sendPage = (res, file) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(fs.readFileSync(path.join(__dirname, '..', 'public', file)));
  };
  const handleProtected = createProtectedRoutes({ sessionManager, store, send, sendPage });
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/register')) {
      return sendPage(res, 'register.html');
    }
    if (req.method === 'GET' && req.url === '/login') return sendPage(res, 'login.html');
    if (handleProtected(req, res)) return;
    if (req.method === 'POST' && req.url === '/api/login') {
      // Requiring JSON blocks cross-site HTML form posts (login CSRF).
      if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) {
        return send(res, 415, { message: 'Content-Type must be application/json.' });
      }
      let body;
      try { body = await readJson(req); } catch { return send(res, 400, { message: 'Invalid request body.' }); }
      const { errors, values } = validateLogin(body);
      if (Object.keys(errors).length) {
        return send(res, 400, { message: 'Please correct the errors below.', errors });
      }
      try {
        const user = await store.verifyCredentials(values.email, values.password);
        if (!user) return send(res, 401, { message: 'Invalid email or password.' });
        return send(res, 200, { message: 'Login successful.', user }, sessionManager.login(req, user.email));
      } catch {
        return send(res, 500, { message: 'Something went wrong. Please try again later.' });
      }
    }
    if (req.method === 'POST' && req.url === '/api/logout') {
      return send(res, 200, { message: 'You have been logged out.' }, sessionManager.logout(req));
    }
    if (req.method === 'POST' && req.url === '/api/register') {
      let body;
      try { body = await readJson(req); } catch { return send(res, 400, { message: 'Invalid request body.' }); }
      const { errors, values } = validateRegistration(body);
      if (Object.keys(errors).length) {
        return send(res, 400, { message: 'Please correct the errors below.', errors });
      }
      try {
        const user = await store.create(values);
        return send(res, 201, { message: 'Registration successful. Your account has been created.', user });
      } catch (e) {
        if (e instanceof DuplicateEmailError) {
          return send(res, 409, { message: 'An account with this email already exists.', errors: { email: 'This email is already registered.' } });
        }
        return send(res, 500, { message: 'Something went wrong. Please try again later.' });
      }
    }
    send(res, 404, { message: 'Not found.' });
  });
}

if (require.main === module) {
  const port = process.env.PORT || 3000;
  createServer().listen(port, () => console.log(`Listening on http://localhost:${port}`));
}

module.exports = { createServer };
