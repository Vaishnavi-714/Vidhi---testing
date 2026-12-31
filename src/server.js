'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const { validateRegistration, validateLogin, validateResetRequest, validateNewPassword } = require('./validation');
const { UserStore, DuplicateEmailError } = require('./userStore');
const { SessionStore } = require('./sessionStore');
const { PasswordResetService, ResetTokenError } = require('./passwordReset');

const SESSION_COOKIE = 'sid';

function getSessionToken(req) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [name, value] = part.trim().split('=');
    if (name === SESSION_COOKIE) return value;
  }
  return undefined;
}

function sessionCookie(req, token, maxAgeSeconds) {
  const secure = req.socket.encrypted || process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}${secure}`;
}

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

function createServer(store = new UserStore(), sessions = new SessionStore(),
  resets = new PasswordResetService({ users: store, sessions })) {
  const send = (res, status, obj, headers = {}) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers });
    res.end(JSON.stringify(obj));
  };
  const sendPage = (res, file) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(fs.readFileSync(path.join(__dirname, '..', 'public', file)));
  };
  const currentUser = (req) => {
    const session = sessions.get(getSessionToken(req));
    return session ? store.getPublicByEmail(session.email) : null;
  };
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && (req.url === '/' || req.url === '/register')) {
      return sendPage(res, 'register.html');
    }
    if (req.method === 'GET' && req.url === '/login') return sendPage(res, 'login.html');
    if (req.method === 'GET' && req.url === '/forgot-password') return sendPage(res, 'forgot-password.html');
    if (req.method === 'GET' && req.url === '/reset-password') return sendPage(res, 'reset-password.html');
    if (req.method === 'POST' && req.url.startsWith('/api/password-reset/')) {
      if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) {
        return send(res, 415, { message: 'Content-Type must be application/json.' });
      }
      let body;
      try { body = await readJson(req); } catch { return send(res, 400, { message: 'Invalid request body.' }); }
      try {
        if (req.url === '/api/password-reset/request') {
          const { errors, values } = validateResetRequest(body);
          if (Object.keys(errors).length) {
            return send(res, 400, { message: 'Please correct the errors below.', errors });
          }
          resets.requestReset(values.email);
          return send(res, 200, { message: 'If an account exists for that email, a password reset link has been sent.' });
        }
        if (req.url === '/api/password-reset/verify') {
          resets.verifyToken(body?.token);
          return send(res, 200, { message: 'Enter your new password.' });
        }
        if (req.url === '/api/password-reset/confirm') {
          resets.verifyToken(body?.token); // Report a dead link before any password errors.
          const { errors, values } = validateNewPassword(body);
          if (Object.keys(errors).length) {
            return send(res, 400, { message: 'Please correct the errors below.', errors });
          }
          await resets.resetPassword(body.token, values.password);
          return send(res, 200, { message: 'Your password has been reset. You can now log in with your new password.' });
        }
      } catch (e) {
        if (e instanceof ResetTokenError) {
          return send(res, e.reason === 'invalid' ? 400 : 410, { message: e.message, reason: e.reason });
        }
        return send(res, 500, { message: 'Something went wrong. Please try again later.' });
      }
    }
    if (req.method === 'GET' && req.url === '/dashboard') {
      if (!currentUser(req)) {
        res.writeHead(302, { Location: '/login', 'Cache-Control': 'no-store' });
        return res.end();
      }
      return sendPage(res, 'dashboard.html');
    }
    if (req.method === 'GET' && req.url === '/api/me') {
      const user = currentUser(req);
      if (!user) return send(res, 401, { message: 'Please log in to continue.' });
      return send(res, 200, { user });
    }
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
        sessions.destroy(getSessionToken(req));
        const token = sessions.create(user.email);
        return send(res, 200, { message: 'Login successful.', user },
          { 'Set-Cookie': sessionCookie(req, token, Math.floor(sessions.ttlMs / 1000)) });
      } catch {
        return send(res, 500, { message: 'Something went wrong. Please try again later.' });
      }
    }
    if (req.method === 'POST' && req.url === '/api/logout') {
      sessions.destroy(getSessionToken(req));
      return send(res, 200, { message: 'You have been logged out.' }, { 'Set-Cookie': sessionCookie(req, '', 0) });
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
